"""prompt-guard-lite: lightweight prompt-injection and guardrail risk scoring."""

from prompt_guard_lite.engine import PromptGuardEngine, normalize_text
from prompt_guard_lite.rules import DEFAULT_RULES, DetectionRule
from prompt_guard_lite.schemas import (
    GuardrailDecision,
    GuardrailPolicy,
    RuleMatch,
    Severity,
    ThreatCategory,
    Verdict,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_RULES",
    "DetectionRule",
    "GuardrailDecision",
    "GuardrailPolicy",
    "PromptGuardEngine",
    "RuleMatch",
    "Severity",
    "ThreatCategory",
    "Verdict",
    "normalize_text",
]
