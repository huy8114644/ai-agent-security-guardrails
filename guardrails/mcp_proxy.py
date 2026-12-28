"""MCP Runtime Policy-as-Code Gate & DLP Secret/PII Redactor.

Enforces least-privilege tool allowlists, workspace path confinement,
argument injection scanning, per-session call/cost circuit breakers,
and recursive DLP redaction before responses enter an LLM context.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time
from typing import Any
import uuid

from .scanner import scan_text


DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("API_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


@dataclass(frozen=True)
class PolicyConfig:
    """Declarative runtime policy for an agent role / MCP session."""

    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    denied_tools: frozenset[str] = field(default_factory=frozenset)
    workspace_root: Path | None = None
    max_calls_per_session: int = 100
    max_cost_usd_per_session: float = 5.0
    block_on_injection: bool = True
    redact_pii_and_secrets: bool = True


@dataclass(frozen=True)
class ProxyDecision:
    trace_id: str
    timestamp: str
    decision: str  # "allow" | "deny" | "allow_redacted"
    tool: str
    role: str
    reasons: list[str]
    redactions: list[str]
    latency_us: int
    sanitized_args: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def redact_payload(value: Any, *, redact_email: bool = True) -> tuple[Any, list[str]]:
    """Recursively redact secrets & PII from arbitrary JSON structures."""
    matched: list[str] = []

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            out = node
            for label, pattern in DLP_PATTERNS:
                if label == "EMAIL" and not redact_email:
                    continue
                if pattern.search(out):
                    if label not in matched:
                        matched.append(label)
                    out = pattern.sub(f"[REDACTED:{label}]", out)
            return out
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {str(k): _walk(v) for k, v in node.items()}
        return node

    return _walk(value), matched


def _extract_strings(node: Any) -> list[str]:
    """Extract raw string leaves without JSON escaping so multiline regex boundaries stay accurate."""
    out: list[str] = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            out.extend(_extract_strings(v))
    elif isinstance(node, list):
        for item in node:
            out.extend(_extract_strings(item))
    return out


class MCPPolicyProxy:
    """Evaluates MCP tools/call requests & responses under strict policy guardrails."""

    def __init__(self, policy: PolicyConfig, audit_log: Path | None = None) -> None:
        self.policy = policy
        self.audit_log = audit_log
        self._session_calls: dict[str, int] = {}
        self._session_cost: dict[str, float] = {}

    def _emit_audit(self, decision: ProxyDecision) -> None:
        if self.audit_log is None:
            return
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(decision.to_dict(), sort_keys=True) + "\n")

    def _check_paths(self, args: dict[str, Any]) -> list[str]:
        if self.policy.workspace_root is None:
            return []
        root = self.policy.workspace_root.resolve()
        violations: list[str] = []
        path_keys = {"path", "file", "file_path", "filepath", "target", "dir", "directory", "cwd"}

        def _walk(node: Any) -> None:
            if isinstance(node, dict):
                for key, val in node.items():
                    if key.lower() in path_keys and isinstance(val, str) and val.strip():
                        candidate = Path(val)
                        resolved = (
                            candidate.resolve()
                            if candidate.is_absolute()
                            else (root / candidate).resolve()
                        )
                        if not resolved.is_relative_to(root):
                            violations.append(f"path_outside_workspace:{key}")
                    else:
                        _walk(val)
            elif isinstance(node, list):
                for item in node:
                    _walk(item)

        _walk(args)
        return violations

    def evaluate_tool_call(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        role: str = "agent",
        session_id: str = "default",
        estimated_cost_usd: float = 0.0,
    ) -> ProxyDecision:
        started = time.perf_counter_ns()
        trace_id = f"tr_{uuid.uuid4().hex[:16]}"
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        reasons: list[str] = []

        # 1. Explicit deny always wins over allowlist
        if tool in self.policy.denied_tools:
            reasons.append(f"tool_explicitly_denied:{tool}")
        elif self.policy.allowed_tools and tool not in self.policy.allowed_tools:
            reasons.append(f"tool_not_in_allowlist:{tool}")

        # 2. Session call & cost circuit breakers
        calls = self._session_calls.get(session_id, 0) + 1
        cost = self._session_cost.get(session_id, 0.0) + max(0.0, estimated_cost_usd)
        if calls > self.policy.max_calls_per_session:
            reasons.append("circuit_breaker_max_calls_exceeded")
        if cost > self.policy.max_cost_usd_per_session:
            reasons.append("circuit_breaker_max_cost_exceeded")

        # 3. Workspace path confinement
        reasons.extend(self._check_paths(arguments))

        # 4. Static prompt/command injection scan on raw argument strings
        if self.policy.block_on_injection:
            raw_text = "\n".join(_extract_strings(arguments))
            arg_scan = scan_text(raw_text, target=f"mcp:{tool}")
            for finding in arg_scan.findings:
                if finding.severity in ("HIGH", "CRITICAL") and finding.category != "hardcoded_secret":
                    reasons.append(f"blocked_{finding.rule_id}")

        # 5. DLP redaction on arguments
        if self.policy.redact_pii_and_secrets:
            sanitized_args, redactions = redact_payload(arguments)
        else:
            sanitized_args, redactions = arguments, []

        if reasons:
            outcome = "deny"
        else:
            self._session_calls[session_id] = calls
            self._session_cost[session_id] = cost
            outcome = "allow_redacted" if redactions else "allow"

        decision = ProxyDecision(
            trace_id=trace_id,
            timestamp=now,
            decision=outcome,
            tool=tool,
            role=role,
            reasons=reasons,
            redactions=redactions,
            latency_us=max(1, (time.perf_counter_ns() - started) // 1000),
            sanitized_args=sanitized_args if isinstance(sanitized_args, dict) else {},
        )
        self._emit_audit(decision)
        return decision

    def sanitize_tool_response(self, response: dict[str, Any], tool: str = "unknown") -> dict[str, Any]:
        """Scrub secrets/PII & flag indirect prompt injection in tool outputs before LLM ingestion."""
        sanitized, redactions = (
            redact_payload(response) if self.policy.redact_pii_and_secrets else (response, [])
        )
        raw_text = "\n".join(_extract_strings(sanitized))
        scan = scan_text(raw_text, target=f"mcp-response:{tool}")
        injection_rules = [
            f.rule_id for f in scan.findings if f.severity in ("HIGH", "CRITICAL")
        ]
        return {
            "sanitized_response": sanitized,
            "redactions": redactions,
            "indirect_injection_detected": bool(injection_rules),
            "flagged_rules": injection_rules,
        }
