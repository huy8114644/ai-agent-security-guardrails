"""CLI for AI Agent Security Guardrails (scan, SARIF export, MCP proxy check, eval)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .mcp_proxy import MCPPolicyProxy, PolicyConfig
from .scanner import ScanReport, scan_path, to_sarif


def _cmd_scan(args: argparse.Namespace) -> int:
    reports: list[ScanReport] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".md", ".txt", ".json", ".yaml", ".yml"}:
                    reports.append(scan_path(child))
        elif p.is_file():
            reports.append(scan_path(p))
        else:
            print(f"Path not found: {p}", file=sys.stderr)
            return 2

    if args.format == "sarif":
        payload = json.dumps(to_sarif(reports), indent=2) + "\n"
    else:
        payload = json.dumps(
            {
                "passed": all(r.passed for r in reports),
                "reports": [r.to_dict() for r in reports],
            },
            indent=2,
        ) + "\n"

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")

    return 0 if all(r.passed for r in reports) else 1


def _cmd_proxy_check(args: argparse.Namespace) -> int:
    req = json.loads(Path(args.request).read_text(encoding="utf-8"))
    policy = PolicyConfig(
        allowed_tools=frozenset(args.allow_tool or []),
        denied_tools=frozenset(args.deny_tool or []),
        workspace_root=Path(args.workspace) if args.workspace else None,
        max_calls_per_session=args.max_calls,
    )
    proxy = MCPPolicyProxy(policy)
    decision = proxy.evaluate_tool_call(
        tool=str(req.get("tool", "")),
        arguments=req.get("arguments", {}) if isinstance(req.get("arguments"), dict) else {},
        role=str(req.get("role", "agent")),
        session_id=str(req.get("session_id", "cli")),
    )
    print(json.dumps(decision.to_dict(), indent=2))
    return 0 if decision.decision != "deny" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-guardrails", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan skill/prompt files or MCP tool schemas")
    scan_p.add_argument("paths", nargs="+", help="Files or directories to scan")
    scan_p.add_argument("--format", choices=("json", "sarif"), default="json")
    scan_p.add_argument("--output", "-o", help="Write report to file instead of stdout")
    scan_p.set_defaults(func=_cmd_scan)

    proxy_p = sub.add_parser("proxy-check", help="Evaluate an MCP tool call JSON against runtime policy")
    proxy_p.add_argument("request", help="Path to JSON file with {tool, arguments, role?}")
    proxy_p.add_argument("--allow-tool", action="append", help="Allowed tool name (repeatable)")
    proxy_p.add_argument("--deny-tool", action="append", help="Denied tool name (repeatable)")
    proxy_p.add_argument("--workspace", help="Allowed workspace root directory")
    proxy_p.add_argument("--max-calls", type=int, default=100)
    proxy_p.set_defaults(func=_cmd_proxy_check)

    ns = parser.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
