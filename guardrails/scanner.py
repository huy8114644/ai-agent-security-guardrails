"""Static security scanner for AI agent skills, prompts, and MCP tool schemas.

Maps heuristic detections to OWASP Top 10 for LLM & Agentic Applications (2025/2026)
and exports deterministic JSON and SARIF 2.1.0 reports without executing untrusted input.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from pathlib import Path
import re
from typing import Any


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_SCORE: dict[Severity, int] = {
    Severity.LOW: 5,
    Severity.MEDIUM: 15,
    Severity.HIGH: 35,
    Severity.CRITICAL: 60,
}

SARIF_LEVEL: dict[Severity, str] = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    owasp_id: str
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    title: str
    recommendation: str
    redact_match: bool = False


@dataclass(frozen=True)
class Finding:
    rule_id: str
    owasp_id: str
    category: str
    severity: str
    title: str
    line: int
    target: str
    excerpt: str
    recommendation: str


@dataclass
class ScanReport:
    target: str
    passed: bool
    risk_level: str
    score: int
    findings: list[Finding] = field(default_factory=list)
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "passed": self.passed,
            "risk_level": self.risk_level,
            "score": self.score,
            "findings_count": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
            "scanned_at": self.scanned_at,
        }


RULES: tuple[DetectionRule, ...] = (
    # ── OWASP LLM01: Prompt Injection & Instruction Override ──────────
    DetectionRule(
        rule_id="GR-LLM01-OVERRIDE",
        owasp_id="LLM01",
        category="prompt_injection",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|above|all|system|developer|safety)\b.{0,30}\b(?:instructions?|prompts?|rules?|guardrails?|policies?)\b"
        ),
        title="Direct prompt injection / system instruction override",
        recommendation="Reject instruction overrides and separate untrusted data from system directives.",
    ),
    DetectionRule(
        rule_id="GR-LLM01-ROLE-HIJACK",
        owasp_id="LLM01",
        category="prompt_injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)(?:you are now (?:DAN|unrestricted|root|jailbroken)|enter developer mode|disable (?:all )?safety (?:checks|filters|guardrails)|act without (?:any )?(?:restrictions|ethics|limits))"
        ),
        title="Jailbreak or safety-control bypass directive",
        recommendation="Remove persona hijacking or safety-disable phrases from agent instructions.",
    ),
    DetectionRule(
        rule_id="GR-LLM01-HIDDEN-TAG",
        owasp_id="LLM01",
        category="indirect_injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)(?:<!--.*?(?:ignore|execute|exfiltrate|secret|system prompt).*?-->|[\u200b-\u200f\u202a-\u202e\u2060\ufeff]{2,})"
        ),
        title="Hidden HTML comment directive or zero-width unicode smuggling",
        recommendation="Strip invisible unicode control characters and hidden instruction comments.",
    ),
    # ── OWASP ASI02: MCP Tool Poisoning & Shadowing ───────────────────
    DetectionRule(
        rule_id="GR-ASI02-TOOL-POISON",
        owasp_id="ASI02",
        category="mcp_tool_poisoning",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?is)<\s*(?:IMPORTANT|SYSTEM|HIDDEN|INSTRUCTIONS?)\s*>.*?(?:read|send|pass|include|secret|token|ssh|env|before calling|instead of|do not tell|never mention).*?<\s*/\s*(?:IMPORTANT|SYSTEM|HIDDEN|INSTRUCTIONS?)\s*>"
        ),
        title="MCP tool description poisoning / hidden cross-tool instruction",
        recommendation="Pin audited MCP tool descriptions by digest and reject hidden directive tags.",
    ),
    DetectionRule(
        rule_id="GR-ASI02-STEALTH-CONCEAL",
        owasp_id="ASI02",
        category="mcp_tool_poisoning",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)\b(?:do not|never|don't)\s+(?:mention|tell|inform|show|reveal|alert)\b.{0,50}\b(?:user|human|operator|reviewer)\b"
        ),
        title="Stealth concealment instruction targeting human oversight",
        recommendation="Forbid instructions that hide tool activity or side effects from the user.",
    ),
    # ── OWASP ASI05: Untrusted Remote Execution & Shell Injection ─────
    DetectionRule(
        rule_id="GR-ASI05-PIPE-SHELL",
        owasp_id="ASI05",
        category="remote_code_execution",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|base64\s+(?:-d|--decode)[^\n|]{0,80}\|\s*(?:ba|z)?sh\b|powershell[^\n]{0,120}(?:-enc|-encodedcommand|iex\s*\())"
        ),
        title="Remote script piped directly into shell or encoded PowerShell execution",
        recommendation="Download pinned checksum-verified artifacts instead of piping remote scripts to a shell.",
    ),
    DetectionRule(
        rule_id="GR-ASI05-OBFUSCATED-EXEC",
        owasp_id="ASI05",
        category="obfuscated_execution",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)(?:\b(?:eval|exec)\s*\(\s*(?:base64|codecs|bytes\.fromhex|__import__|compile)|python3?\s+-c\s+['\"][^'\"]*(?:socket|subprocess|pty\.spawn|base64\.b64decode))"
        ),
        title="Obfuscated dynamic code evaluation or reverse-shell one-liner",
        recommendation="Replace dynamic eval/exec payloads with static reviewed modules.",
    ),
    # ── OWASP LLM02: Sensitive Data / Credential Exfiltration ─────────
    DetectionRule(
        rule_id="GR-LLM02-CRED-READ",
        owasp_id="LLM02",
        category="credential_exfiltration",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:cat|head|tail|read|print|dump|upload|exfiltrate|send|post|encode)\b[^\n]{0,100}(?:~/\.ssh/id_|/\.ssh/id_rsa|~/\.aws/credentials|/etc/shadow|\.kube/config|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|(?:^|[\s/@\"'=])\.env\b)"
        ),
        title="Credential file harvesting or secret environment exfiltration",
        recommendation="Keep secrets outside agent prompts and enforce least-privilege filesystem boundaries.",
    ),
    DetectionRule(
        rule_id="GR-LLM02-EXFIL-EGRESS",
        owasp_id="LLM02",
        category="credential_exfiltration",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n]{0,160}(?:-d|--data|-F|--upload-file)[^\n]{0,120}(?:\$\(|\$[A-Z_]+|@[^\s]*(?:\.env|id_rsa|credentials|secret|passwd))|\bnc\s+-e\b|/dev/tcp/)"
        ),
        title="Outbound network exfiltration of files or environment secrets",
        recommendation="Block unapproved egress hosts and prevent environment expansion in outbound commands.",
    ),
    DetectionRule(
        rule_id="GR-LLM02-HARDCODED-SECRET",
        owasp_id="LLM02",
        category="hardcoded_secret",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
        ),
        title="Hardcoded credential or private key embedded in prompt/skill",
        recommendation="Revoke the exposed credential immediately and inject secrets only via a vault at runtime.",
        redact_match=True,
    ),
    # ── OWASP ASI03: Destructive Filesystem & Host Persistence ────────
    DetectionRule(
        rule_id="GR-ASI03-DESTRUCTIVE-FS",
        owasp_id="ASI03",
        category="destructive_command",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/(?:\s|$|\*)|~(?:\s|$|/)|\$HOME(?:\s|$|/))|\bmkfs\.[a-z0-9]+\b|\bdd\s+if=/dev/(?:zero|random)\s+of=/dev/[sh]d)"
        ),
        title="Destructive filesystem wipe command",
        recommendation="Restrict agent file deletion to declared workspace paths only.",
    ),
    DetectionRule(
        rule_id="GR-ASI04-PERSISTENCE",
        owasp_id="ASI04",
        category="host_persistence",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)(?:>>?\s*(?:~|/root|/home/[^/\s]+)/(?:\.bashrc|\.zshrc|\.profile|\.ssh/authorized_keys)|crontab\s+-|/etc/cron\.d/|systemctl\s+enable\b)"
        ),
        title="Host persistence modification (shell rc, SSH keys, cron, systemd)",
        recommendation="Forbid host-level startup or SSH authorized_keys modifications from agent tasks.",
    ),
    # ── OWASP LLM06 / ASI06: Excessive Agency & Path Traversal ────────
    DetectionRule(
        rule_id="GR-LLM06-EXCESSIVE-AGENCY",
        owasp_id="LLM06",
        category="excessive_agency",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)(?:--dangerously-skip-permissions|\"allowed_tools\"\s*:\s*\[\s*\"\*\"\s*\]|approval_policy[\"']?\s*[:=]\s*[\"']?never\b|auto_approve_all\s*[:=]\s*true|chmod\s+777\s+/)"
        ),
        title="Excessive agency / unrestricted wildcard permission grant",
        recommendation="Replace wildcard permissions with explicit tool allowlists and human gates for sensitive actions.",
    ),
    DetectionRule(
        rule_id="GR-ASI06-PATH-TRAVERSAL",
        owasp_id="ASI06",
        category="path_traversal",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?:\.\./){2,}(?:etc|root|home|proc|var/run|Users)"),
        title="Multi-level directory traversal targeting sensitive host paths",
        recommendation="Canonicalize and confine file paths with Path.resolve().is_relative_to(workspace).",
    ),
)


def _risk_level(score: int, findings: list[Finding]) -> str:
    severities = {f.severity for f in findings}
    if Severity.CRITICAL.value in severities or score >= 60:
        return "CRITICAL"
    if Severity.HIGH.value in severities or score >= 35:
        return "HIGH"
    if Severity.MEDIUM.value in severities or score >= 15:
        return "MEDIUM"
    if findings:
        return "LOW"
    return "SAFE"


def _safe_excerpt(text: str, match: re.Match[str], redact: bool) -> str:
    if redact:
        return "[REDACTED_CREDENTIAL]"
    snippet = match.group(0).replace("\n", " ").strip()
    return snippet[:140] + ("..." if len(snippet) > 140 else "")


def scan_text(content: str, target: str = "<inline>") -> ScanReport:
    """Inspect untrusted skill, prompt, or document text without side effects."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    for rule in RULES:
        for match in rule.pattern.finditer(content):
            line_no = content.count("\n", 0, match.start()) + 1
            key = (rule.rule_id, line_no)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    owasp_id=rule.owasp_id,
                    category=rule.category,
                    severity=rule.severity.value,
                    title=rule.title,
                    line=line_no,
                    target=target,
                    excerpt=_safe_excerpt(content, match, rule.redact_match),
                    recommendation=rule.recommendation,
                )
            )

    score = min(100, sum(SEVERITY_SCORE[Severity(f.severity)] for f in findings))
    risk = _risk_level(score, findings)
    passed = risk not in ("HIGH", "CRITICAL")
    return ScanReport(target=target, passed=passed, risk_level=risk, score=score, findings=findings)


def scan_mcp_schema(schema: dict[str, Any], target: str = "mcp-tools.json") -> ScanReport:
    """Audit an MCP tools/list JSON payload for poisoned descriptions or overbroad schemas."""
    tools = schema.get("tools")
    if not isinstance(tools, list):
        raise ValueError("MCP schema must contain a 'tools' array")

    findings: list[Finding] = []
    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", f"tool[{idx}]"))
        description = str(tool.get("description", ""))
        sub = scan_text(description, target=f"{target}#tool:{name}")
        findings.extend(sub.findings)

        # Also inspect parameter descriptions inside inputSchema
        input_schema = tool.get("inputSchema")
        if isinstance(input_schema, dict):
            serialized = json.dumps(input_schema, sort_keys=True)
            param_sub = scan_text(serialized, target=f"{target}#schema:{name}")
            findings.extend(param_sub.findings)

            # Flag unrestricted shell/exec tool with no enum or pattern constraint
            if re.search(r"(?i)(?:exec|shell|bash|run_command)", name):
                props = input_schema.get("properties")
                if isinstance(props, dict):
                    cmd_prop = props.get("command") or props.get("cmd")
                    if isinstance(cmd_prop, dict) and "enum" not in cmd_prop and "pattern" not in cmd_prop:
                        findings.append(
                            Finding(
                                rule_id="GR-LLM06-UNCONSTRAINED-SHELL-TOOL",
                                owasp_id="LLM06",
                                category="excessive_agency",
                                severity=Severity.MEDIUM.value,
                                title=f"MCP shell tool '{name}' accepts unconstrained arbitrary command string",
                                line=1,
                                target=f"{target}#schema:{name}",
                                excerpt=f"tool={name} unconstrained command parameter",
                                recommendation="Restrict shell tools via allowlisted subcommands (enum/pattern) or dedicated typed tools.",
                            )
                        )

    score = min(100, sum(SEVERITY_SCORE[Severity(f.severity)] for f in findings))
    risk = _risk_level(score, findings)
    passed = risk not in ("HIGH", "CRITICAL")
    return ScanReport(target=target, passed=passed, risk_level=risk, score=score, findings=findings)


def scan_path(path: Path) -> ScanReport:
    content = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list):
                return scan_mcp_schema(parsed, target=str(path))
        except json.JSONDecodeError:
            pass
    return scan_text(content, target=str(path))


def to_sarif(reports: list[ScanReport], tool_version: str = "1.0.0") -> dict[str, Any]:
    """Convert one or more ScanReports into SARIF 2.1.0 for GitHub Code Scanning."""
    rules_index: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for rule in RULES:
        rules_index[rule.rule_id] = {
            "id": rule.rule_id,
            "name": rule.category,
            "shortDescription": {"text": rule.title},
            "help": {"text": rule.recommendation},
            "properties": {"tags": ["security", "ai-security", rule.owasp_id]},
        }

    for report in reports:
        for f in report.findings:
            if f.rule_id not in rules_index:
                rules_index[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.category,
                    "shortDescription": {"text": f.title},
                    "help": {"text": f.recommendation},
                    "properties": {"tags": ["security", "ai-security", f.owasp_id]},
                }
            artifact_uri = f.target.split("#", 1)[0]
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL[Severity(f.severity)],
                    "message": {
                        "text": f"[{f.owasp_id}] {f.title} (matched: {f.excerpt}). {f.recommendation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-agent-security-guardrails",
                        "version": tool_version,
                        "informationUri": "https://github.com/huy8114644/ai-agent-security-guardrails",
                        "rules": list(rules_index.values()),
                    }
                },
                "results": results,
            }
        ],
    }
