"""Audit event serialization and batch evaluation helpers for prompt-guard-lite."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from prompt_guard_lite.engine import PromptGuardEngine
from prompt_guard_lite.schemas import GuardrailDecision, Verdict


def prompt_fingerprint(text: str) -> str:
    """Return a non-reversible SHA-256 hex digest so raw user text is never logged."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEvent:
    """Privacy-preserving audit record for a single guardrail evaluation."""

    timestamp_utc: str
    prompt_sha256: str
    verdict: str
    risk_score: float
    categories: tuple[str, ...]
    rule_ids: tuple[str, ...]
    obfuscation_detected: bool
    latency_ms: float
    policy_version: str
    source_app: str = "generic"

    @classmethod
    def from_decision(
        cls,
        text: str,
        decision: GuardrailDecision,
        *,
        source_app: str = "generic",
        timestamp: datetime | None = None,
    ) -> AuditEvent:
        ts = (timestamp or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        return cls(
            timestamp_utc=ts,
            prompt_sha256=prompt_fingerprint(text),
            verdict=decision.verdict.value,
            risk_score=round(decision.risk_score, 2),
            categories=tuple(c.value for c in decision.categories),
            rule_ids=tuple(m.rule_id for m in decision.matches),
            obfuscation_detected=decision.obfuscation_detected,
            latency_ms=round(decision.latency_ms, 3),
            policy_version=decision.policy_version,
            source_app=source_app,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_utc": self.timestamp_utc,
            "prompt_sha256": self.prompt_sha256,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "categories": list(self.categories),
            "rule_ids": list(self.rule_ids),
            "obfuscation_detected": self.obfuscation_detected,
            "latency_ms": self.latency_ms,
            "policy_version": self.policy_version,
            "source_app": self.source_app,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


@dataclass(frozen=True)
class BatchSummary:
    """Aggregate metrics across a batch of evaluated prompts."""

    total: int
    allowed: int
    warned: int
    blocked: int
    average_risk_score: float
    top_categories: tuple[tuple[str, int], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "allowed": self.allowed,
            "warned": self.warned,
            "blocked": self.blocked,
            "average_risk_score": round(self.average_risk_score, 2),
            "top_categories": [{"category": k, "count": v} for k, v in self.top_categories],
        }


def evaluate_batch(
    prompts: Iterable[str],
    engine: PromptGuardEngine | None = None,
    *,
    source_app: str = "generic",
) -> tuple[list[AuditEvent], BatchSummary]:
    """Evaluate a stream of prompts and return privacy-safe audit events + summary."""
    guard = engine or PromptGuardEngine()
    events: list[AuditEvent] = []
    counts = Counter[Verdict]()
    cat_counts = Counter[str]()
    total_score = 0.0

    for text in prompts:
        decision = guard.evaluate(text)
        counts[decision.verdict] += 1
        total_score += decision.risk_score
        for cat in decision.categories:
            cat_counts[cat.value] += 1
        events.append(AuditEvent.from_decision(text, decision, source_app=source_app))

    total = len(events)
    avg = (total_score / total) if total else 0.0
    summary = BatchSummary(
        total=total,
        allowed=counts[Verdict.ALLOW],
        warned=counts[Verdict.WARN],
        blocked=counts[Verdict.BLOCK],
        average_risk_score=round(avg, 2),
        top_categories=tuple(cat_counts.most_common(5)),
    )
    return events, summary


def serialize_ndjson(events: Iterable[AuditEvent]) -> str:
    """Serialize audit events as newline-delimited JSON (NDJSON)."""
    return "\n".join(event.to_json() for event in events)
