<div align="center">

<img src="assets/hero-banner.svg" alt="prompt-guard-lite — Garnet Shadow & Amber Sentinel" width="1000">

<br/>

[![CI](https://github.com/lois4801/prompt-guard-lite/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/lois4801/prompt-guard-lite/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-1A0E12?style=flat-square&labelColor=F43F5E)
![Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-1E293B?style=flat-square)
![Tests](https://img.shields.io/badge/tests-24%20passing-10B981?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-334155?style=flat-square)

<p><strong>Prompt Guard Lite</strong> — Sub-millisecond prompt-injection, jailbreak, and secret-exfiltration detector with Unicode obfuscation normalization, policy scoring, and NDJSON auditing.</p>

</div>

---

## 1. Architecture & Workflow Visuals

### Visual 1: Architecture Flow

<div align="center">
  <img src="assets/architecture-flow.gif" alt="prompt-guard-lite — Architecture Flow" width="940">
</div>

**What this visual shows and why it matters:** Traces incoming prompts through Unicode De-Obfuscation, Weighted Rule Scoring, Allowlist Reconciliation, and ALLOW/WARN/BLOCK policy enforcement with NDJSON auditing.

### Visual 2: Decision Tree

<div align="center">
  <img src="assets/decision-tree.gif" alt="prompt-guard-lite — Decision Tree" width="940">
</div>

**What this visual shows and why it matters:** Decision tree mapping cumulative risk scores and threat categories to exact guardrail actions.

### Visual 3: Workflow Process

<div align="center">
  <img src="assets/workflow-process.gif" alt="prompt-guard-lite — Workflow Process" width="940">
</div>

**What this visual shows and why it matters:** Shows single-prompt and batch evaluation workflows producing structured security telemetry.

---

## 2. Why This Matters

Prompt injection and zero-width Unicode obfuscation can hijack LLM agents into leaking system prompts or invoking unauthorized tools. This guardrail library provides a fast, zero-dependency, explainable detection layer that normalizes hidden characters, scores threat categories, and emits privacy-safe fingerprinted NDJSON audit logs.

---

## 3. Module & Capability Matrix

| Module | Core Primitives | Guarantees & Failure Modes Handled |
| --- | --- | --- |
| `engine.py` | PromptGuardEngine, normalize_text | Strips zero-width/homoglyph obfuscation, evaluates weighted threat rules, and applies allowlists |
| `rules.py / schemas.py` | DetectionRule, GuardrailPolicy, GuardrailDecision | Configurable WARN/BLOCK thresholds and structured threat verdicts |
| `audit.py / cli.py` | evaluate_batch, prompt_fingerprint, serialize_ndjson, prompt-guard CLI | Batch evaluation with SHA-256 prompt fingerprints and NDJSON SIEM export |

---

## 4. Quickstart & Runnable Walkthrough

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
prompt-guard --help
```

---

## Multi-Language Implementations (TypeScript, Go, Java, C, C# / .NET 8 & SQLite SQL)

Alongside the primary Python package in `src/`, this repository includes native, zero-dependency domain implementations of **Prompt Injection & Jailbreak Guard Engine** under `implementations/` so engineering teams can adopt or benchmark the same core logic across polyglot stacks:

| Language / Runtime | Directory | Run / Verification Command |
| :--- | :--- | :--- |
| **TypeScript (Node 24)** | `implementations/typescript/` | `node --test implementations/typescript/index.test.ts` |
| **Go (1.21+)** | `implementations/go/` | `cd implementations/go && go test -v ./...` |
| **Java (21 LTS)** | `implementations/java/` | `cd implementations/java && javac CoreEngine.java CoreEngineTest.java && java CoreEngineTest` |
| **C (C11 / GCC)** | `implementations/c/` | `gcc -std=c11 -Wall -Wextra -Werror implementations/c/core.c implementations/c/test_core.c -lm -o /tmp/test_core && /tmp/test_core` |
| **C# / .NET 8 (xUnit)** | `implementations/csharp/` | `dotnet test implementations/csharp/CoreEngine.csproj` |
| **SQLite SQL** | `implementations/sql/` | `python3 -c "import sqlite3; c=sqlite3.connect(':memory:'); c.executescript(open('implementations/sql/schema.sql').read()); print('SQLite schema & seed OK')"` |

---

## 5. Verification & Quality Summary

| Check | Status | Details |
| --- | --- | --- |
| Automated Test Suite | Passing (`24` tests) | Covers core paths, boundary conditions, failure/recovery, adversarial inputs, and CLI smoke tests |
| Visual Identity | Bespoke Luxury Theme | `Garnet Shadow & Amber Sentinel` animated SVG hero (`assets/hero-banner.svg`) + animated workflow visual(s) |
| Runtime Footprint | `0 runtime` | Deterministic, local-first execution with reproducible seeds |
| Security & IP Hygiene | Verified (`0` leaks) | Zero secrets, zero private URLs, zero external credentials — see [`SECURITY.md`](SECURITY.md) |

---

## 6. Security & Scope Boundary

This repository is strictly a **standalone, synthetic open-source reference kit** designed for reproducible engineering verification, architecture evaluation, and CI testing. It contains **no production credentials, no private endpoints, and no proprietary application internals**. See [`SECURITY.md`](SECURITY.md) for responsible disclosure guidelines and [`LICENSE`](LICENSE) for MIT licensing terms.
