"""Command-line interface for prompt-guard-lite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from prompt_guard_lite.audit import evaluate_batch
from prompt_guard_lite.engine import PromptGuardEngine
from prompt_guard_lite.schemas import GuardrailPolicy, Verdict


def _exit_code_for_verdict(verdict: Verdict) -> int:
    if verdict == Verdict.BLOCK:
        return 2
    if verdict == Verdict.WARN:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-guard",
        description="Inspect prompts for injection, jailbreak, and data-exfiltration risk.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", type=str, help="Single prompt string to evaluate.")
    group.add_argument("--file", type=Path, help="Path to newline-delimited prompts file.")
    parser.add_argument("--warn-threshold", type=float, default=35.0, help="WARN threshold (default: 35.0).")
    parser.add_argument("--block-threshold", type=float, default=70.0, help="BLOCK threshold (default: 70.0).")
    parser.add_argument("--source-app", type=str, default="cli", help="Source application tag for audit records.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy = GuardrailPolicy(
        warn_threshold=args.warn_threshold,
        block_threshold=args.block_threshold,
    )
    engine = PromptGuardEngine(policy=policy)

    if args.text is not None:
        decision = engine.evaluate(args.text)
        if args.as_json:
            print(json.dumps(decision.to_dict(), indent=2))
        else:
            print(f"[{decision.verdict.value.upper()}] risk_score={decision.risk_score:.2f} matches={len(decision.matches)}")
        return _exit_code_for_verdict(decision.verdict)

    lines = [line.strip() for line in args.file.read_text(encoding="utf-8").splitlines() if line.strip()]
    events, summary = evaluate_batch(lines, engine=engine, source_app=args.source_app)
    if args.as_json:
        print(json.dumps({"summary": summary.to_dict(), "events": [e.to_dict() for e in events]}, indent=2))
    else:
        print(
            f"Evaluated {summary.total} prompts: "
            f"allow={summary.allowed} warn={summary.warned} block={summary.blocked} "
            f"avg_risk={summary.average_risk_score:.2f}"
        )
    if summary.blocked > 0:
        return 2
    if summary.warned > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
