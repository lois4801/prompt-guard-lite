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
---

## Multi-Language Proof Suite

This repository is part of a **37-repository polyglot open-source engineering suite** spanning 7 production languages and infrastructure stacks. Explore the full [AI Engineering Proof Hub](https://github.com/lois4801/ai-engineering-proof-hub) or jump directly to native flagship repositories:

| Language / Stack | Flagship Repository | Focus Area |
| :--- | :--- | :--- |
| **Python** | [ai-systems-engineering-capstone-kit](https://github.com/lois4801/ai-systems-engineering-capstone-kit) | Unified 6-role AI, ML, Gen AI, Agentic, SWE & FDE primitives |
| **TypeScript** | [ts-agentic-streaming-sdk-kit](https://github.com/lois4801/ts-agentic-streaming-sdk-kit) | SSE/NDJSON streaming, incremental PII redaction & HITL tool sandbox |
| **Go** | [go-ai-gateway-rate-limiter](https://github.com/lois4801/go-ai-gateway-rate-limiter) | Race-free sharded rate limiter, failover router & idempotency middleware |
| **Java 21** | [java-enterprise-ai-workflow-engine](https://github.com/lois4801/java-enterprise-ai-workflow-engine) | Immutable DAG Saga orchestrator, tenant RBAC & SHA-256 audit ledger |
| **C# / .NET 8** | [dotnet-ai-adapter-kit](https://github.com/lois4801/dotnet-ai-adapter-kit) | Enterprise .NET AI provider adapter, circuit breaker & escalation hooks |
| **SQL / dbt** | [sql-dbt-data-quality-kit](https://github.com/lois4801/sql-dbt-data-quality-kit) | ELT runner, data quality gates & dbt staging/mart schema tests |
| **Terraform HCL** | [multicloud-ai-terraform-iac](https://github.com/lois4801/multicloud-ai-terraform-iac) | Multi-cloud AI infrastructure, budget guardrails & policy-as-code |
