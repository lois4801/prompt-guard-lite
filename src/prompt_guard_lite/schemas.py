"""Core data models, enums, and policy validation for prompt-guard-lite."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ThreatCategory(str, Enum):
    """High-level categories of prompt security threats."""

    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    DATA_EXFILTRATION = "data_exfiltration"
    SYSTEM_OVERRIDE = "system_override"
    UNSAFE_TOOL_USE = "unsafe_tool_use"
    OBFUSCATION = "obfuscation"


class Severity(str, Enum):
    """Relative severity level for an individual detection signal."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    """Actionable guardrail verdict returned for every inspected input."""

    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"


@dataclass(frozen=True)
class RuleMatch:
    """Single detection hit produced during prompt inspection."""

    rule_id: str
    category: ThreatCategory
    severity: Severity
    weight: float
    matched_snippet: str
    description: str

    def __post_init__(self) -> None:
        if not self.rule_id.strip():
            raise ValueError("rule_id must be a non-empty string")
        if self.weight < 0 or self.weight > 100:
            raise ValueError(f"weight must be within [0, 100], got {self.weight}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "weight": round(self.weight, 2),
            "matched_snippet": self.matched_snippet,
            "description": self.description,
        }


@dataclass(frozen=True)
class GuardrailPolicy:
    """Configurable threshold and scoring policy for the guardrail engine."""

    warn_threshold: float = 35.0
    block_threshold: float = 70.0
    policy_version: str = "1.0.0"
    max_preview_chars: int = 120
    allowlist_phrases: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not (0.0 < self.warn_threshold < self.block_threshold <= 100.0):
            raise ValueError(
                "Thresholds must satisfy 0 < warn_threshold < block_threshold <= 100 "
                f"(got warn={self.warn_threshold}, block={self.block_threshold})"
            )
        if self.max_preview_chars < 16:
            raise ValueError("max_preview_chars must be at least 16")
        if not self.policy_version.strip():
            raise ValueError("policy_version must be non-empty")

    def verdict_for_score(self, risk_score: float) -> Verdict:
        """Map a numeric risk score in [0, 100] to an actionable Verdict."""
        clamped = max(0.0, min(100.0, float(risk_score)))
        if clamped >= self.block_threshold:
            return Verdict.BLOCK
        if clamped >= self.warn_threshold:
            return Verdict.WARN
        return Verdict.ALLOW


@dataclass(frozen=True)
class GuardrailDecision:
    """Complete evaluation outcome returned by PromptGuardEngine."""

    verdict: Verdict
    risk_score: float
    matches: tuple[RuleMatch, ...]
    sanitized_preview: str
    latency_ms: float
    policy_version: str
    obfuscation_detected: bool = False

    def __post_init__(self) -> None:
        if not (0.0 <= self.risk_score <= 100.0):
            raise ValueError(f"risk_score must be in [0, 100], got {self.risk_score}")
        if self.latency_ms < 0.0:
            raise ValueError(f"latency_ms must be >= 0, got {self.latency_ms}")

    @property
    def is_blocked(self) -> bool:
        return self.verdict == Verdict.BLOCK

    @property
    def categories(self) -> tuple[ThreatCategory, ...]:
        seen: list[ThreatCategory] = []
        for m in self.matches:
            if m.category not in seen:
                seen.append(m.category)
        return tuple(seen)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "risk_score": round(self.risk_score, 2),
            "categories": [c.value for c in self.categories],
            "match_count": len(self.matches),
            "matches": [m.to_dict() for m in self.matches],
            "sanitized_preview": self.sanitized_preview,
            "latency_ms": round(self.latency_ms, 3),
            "policy_version": self.policy_version,
            "obfuscation_detected": self.obfuscation_detected,
        }
