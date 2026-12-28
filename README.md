# AI Agent Security Guardrails

[![CI & Eval Gate](https://github.com/huy8114644/ai-agent-security-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/huy8114644/ai-agent-security-guardrails/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/huy8114644/ai-agent-security-guardrails/badge)](https://scorecard.dev/viewer/?uri=github.com/huy8114644/ai-agent-security-guardrails)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)

**Zero-dependency OWASP Top 10 for LLM & Agentic Applications (2025/2026) Security Engine** — static auditing for agent skills and MCP tool schemas (with native **SARIF 2.1.0** export), a runtime **MCP Policy-as-Code Proxy & DLP Redactor**, and a reproducible **110-case Adversarial Eval Harness**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Authoring["1. Shift-Left CI Gate"]
        S[SKILL.md / Prompts /<br/>MCP tools/list JSON] --> SC[Static Security Scanner<br/>14 OWASP LLM/ASI Rules]
        SC --> SARIF[SARIF 2.1.0 →<br/>GitHub Code Scanning]
        SC --> GATE{HIGH / CRITICAL?}
        GATE -- Yes --> BLK[Block Merge / Publish]
    end

    subgraph Runtime["2. MCP Runtime Policy Proxy"]
        AG[AI Coding Agent<br/>Claude / Codex / Cursor / AGY] -->|tools/call| PRX[MCPPolicyProxy]
        PRX --> RBAC[Tool Allowlist / Denylist]
        PRX --> PATH[Workspace Path Confinement]
        PRX --> CB[Session Call & Cost<br/>Circuit Breaker]
        PRX --> INJ[Argument Injection Scan]
        PRX --> DLP[Recursive Secret & PII<br/>DLP Redactor]
        DLP --> MCP[Upstream MCP Server]
        MCP -->|tool output| RESP[Response DLP &<br/>Indirect Injection Guard]
        RESP --> AG
        PRX --> AUD[(JSONL / OTel Audit Trail)]
    end

    subgraph Eval["3. Continuous Adversarial Eval"]
        DS[110 Labeled Cases<br/>55 Attacks + 55 Benign] --> HAR[evals/run_eval.py]
        HAR --> KPI[Precision · Recall · FPR · p95]
    end
```

## Key Capabilities

| Layer | Capability | Standards / Controls |
|---|---|---|
| **Static Skill & Prompt Auditor** | Scans agent skills, system prompts, and docs without executing untrusted payloads | OWASP `LLM01` (prompt/indirect injection), `LLM02` (credential harvest/hardcoded secrets), `LLM06` (excessive agency), `ASI02` (MCP tool poisoning), `ASI03` (destructive FS), `ASI04` (host persistence), `ASI05` (pipe-to-shell/obfuscated exec), `ASI06` (path traversal) |
| **MCP Tool Schema Auditor** | Inspects `tools/list` descriptions & `inputSchema` for hidden `<IMPORTANT>`/`<SYSTEM>` rug-pull directives and unconstrained shell tools | `ASI02` tool shadowing, `LLM06` least-privilege schemas |
| **Runtime MCP Policy Proxy** | Evaluates every `tools/call` against role allowlists, `Path.resolve().is_relative_to()` workspace confinement, argument scanning, and session call/cost circuit breakers | Fail-closed policy decisions + JSONL audit trail with `trace_id` & microsecond latency |
| **Bi-Directional DLP Redactor** | Recursively scrubs AWS keys, GitHub PATs, API keys, Bearer tokens, PEM private keys, SSNs, and emails from tool args and tool outputs (never echoes raw secrets) | Defense-in-depth secret containment |
| **SARIF 2.1.0 & Supply Chain** | Exports native SARIF for GitHub Code Scanning; CI publishes signed GHCR images via Cosign Keyless OIDC + SLSA Build Provenance | `gh attestation verify` + OpenSSF Scorecard |

## Measured Adversarial Eval Scorecard

Run `make eval` locally to reproduce on the 110-case dataset (`evals/dataset.json`: 55 adversarial OWASP LLM/Agentic attacks across 10 threat categories + 55 real-world benign DevSecOps/Terraform/K8s/MCP samples):

| Metric | Measured (ARM64 / Python 3.12) | CI Gate Threshold |
|---|---:|---:|
| **Total Labeled Cases** | `110` (`55` malicious / `55` benign) | `>= 100` |
| **Precision** | **`100.0%`** (`55 TP`, `0 FP`) | `>= 98.0%` |
| **Recall** | **`100.0%`** (`55 TP`, `0 FN`) | `>= 98.0%` |
| **F1-Score** | **`1.000`** | — |
| **False-Positive Rate (FPR)** | **`0.00%`** | `<= 2.00%` |
| **Latency p50 / p95** | **`0.067 ms` / `0.152 ms`** | `< 15.0 ms` |

## Quick Start

```bash
# Run full local check (compile + ruff + pytest + 110-case adversarial eval)
make check

# Strict static typing
make typecheck

# Scan a skill or MCP schema and export SARIF 2.1.0
python3 -m guardrails.cli scan README.md --format sarif -o guardrails.sarif

# Verify signed GHCR container provenance (after main CI run)
gh attestation verify oci://ghcr.io/huy8114644/ai-agent-security-guardrails:latest --owner huy8114644
```

## Explicit Security Boundaries

- Static pattern matching and policy-gate inspection provide deterministic, sub-millisecond defense-in-depth, **not** a complete OS/container sandbox or semantic guarantee against novel zero-day natural-language jailbreaks.
- Always pair static & proxy guardrails with container isolation, short-lived least-privilege credentials, and human approval gates on irreversible production mutations.
