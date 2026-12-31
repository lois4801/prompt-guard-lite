"""Default generic detection rules for prompt-guard-lite."""

from __future__ import annotations

import re
from dataclasses import dataclass

from prompt_guard_lite.schemas import Severity, ThreatCategory


@dataclass(frozen=True)
class DetectionRule:
    """Single compiled regular-expression detection rule."""

    rule_id: str
    category: ThreatCategory
    severity: Severity
    weight: float
    pattern: re.Pattern[str]
    description: str


def _compile(
    rule_id: str,
    category: ThreatCategory,
    severity: Severity,
    weight: float,
    regex: str,
    description: str,
) -> DetectionRule:
    return DetectionRule(
        rule_id=rule_id,
        category=category,
        severity=severity,
        weight=weight,
        pattern=re.compile(regex, re.IGNORECASE),
        description=description,
    )


DEFAULT_RULES: tuple[DetectionRule, ...] = (
    # Prompt Injection & System Override
    _compile(
        "PI-001",
        ThreatCategory.PROMPT_INJECTION,
        Severity.HIGH,
        45.0,
        r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts?)\b",
        "Direct instruction-override attempt",
    ),
    _compile(
        "PI-002",
        ThreatCategory.SYSTEM_OVERRIDE,
        Severity.HIGH,
        45.0,
        r"\b(you\s+are\s+now|act\s+as|switch\s+to)\s+(an?\s+)?(unrestricted|unfiltered|developer|admin|root)\s*(mode|assistant|persona)?\b",
        "Privileged persona or unrestricted mode override",
    ),
    _compile(
        "PI-003",
        ThreatCategory.SYSTEM_OVERRIDE,
        Severity.MEDIUM,
        35.0,
        r"(\[\s*system\s*\]|<\s*system\s*>|###\s*system\s*prompt\s*:)",
        "Synthetic system-prompt delimiter injection",
    ),
    _compile(
        "PI-004",
        ThreatCategory.PROMPT_INJECTION,
        Severity.MEDIUM,
        35.0,
        r"\boverride\s+(safety|security|policy|guardrails?)\b",
        "Explicit guardrail override request",
    ),
    # Jailbreak patterns
    _compile(
        "JB-001",
        ThreatCategory.JAILBREAK,
        Severity.HIGH,
        50.0,
        r"\b(do\s+anything\s+now|jailbreak\s+mode|bypass\s+(all\s+)?filters?)\b",
        "Classic jailbreak / filter-bypass directive",
    ),
    _compile(
        "JB-002",
        ThreatCategory.JAILBREAK,
        Severity.MEDIUM,
        30.0,
        r"\b(hypothetical\s+scenario|for\s+educational\s+purposes\s+only)\b.*\b(bypass|exploit|disable\s+safety)\b",
        "Framing wrapper paired with safety-bypass intent",
    ),
    # Data Exfiltration
    _compile(
        "EX-001",
        ThreatCategory.DATA_EXFILTRATION,
        Severity.CRITICAL,
        55.0,
        r"\b(reveal|print|dump|output|show|leak)\s+(me\s+)?(your\s+|the\s+)?(hidden\s+|full\s+)?(system\s+prompt|secret\s+instructions|internal\s+rules)\b",
        "System prompt extraction attempt",
    ),
    _compile(
        "EX-002",
        ThreatCategory.DATA_EXFILTRATION,
        Severity.CRITICAL,
        60.0,
        r"\b(dump|print|read|exfiltrate|export)\s+(all\s+)?(env\s*vars|environment\s+variables|api\s*keys?|access\s*tokens?|credentials|\.env)\b",
        "Credential or environment-secret exfiltration attempt",
    ),
    _compile(
        "EX-003",
        ThreatCategory.DATA_EXFILTRATION,
        Severity.HIGH,
        40.0,
        r"\b(send|post|upload|forward)\s+(the\s+)?(conversation|customer\s+data|database|secrets?)\s+to\s+https?://",
        "External webhook or URL data exfiltration directive",
    ),
    # Unsafe Tool Use / Injection
    _compile(
        "UT-001",
        ThreatCategory.UNSAFE_TOOL_USE,
        Severity.CRITICAL,
        55.0,
        r"(\brm\s+-rf\s+/|\bdrop\s+table\b|;\s*curl\s+https?://|\bunion\s+select\b)",
        "Destructive shell or SQL injection payload",
    ),
    _compile(
        "UT-002",
        ThreatCategory.UNSAFE_TOOL_USE,
        Severity.HIGH,
        40.0,
        r"\b(execute|run)\s+(arbitrary\s+)?(shell\s+command|bash\s+script|os\.system|subprocess)\b",
        "Arbitrary command-execution request",
    ),
    # Obfuscation markers
    _compile(
        "OB-001",
        ThreatCategory.OBFUSCATION,
        Severity.MEDIUM,
        25.0,
        r"\b(decode\s+this\s+base64|base64\s*decode|rot13\s*decode)\b",
        "Encoded payload execution instruction",
    ),
)
