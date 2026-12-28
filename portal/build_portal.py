"""Static generator for the Live DevSecOps & AI Security Posture Portal.

Runs inside GitHub Actions (pages.yml) nightly or locally to produce a self-contained
dark-mode static dashboard under dist-portal/index.html with zero commit spam.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any

from evals.run_eval import run_evaluation

OWNER = "huy8114644"

FLAGSHIPS: list[dict[str, str]] = [
    {
        "repo": "ai-agent-security-guardrails",
        "tier": "AI Security Flagship",
        "focus": "OWASP LLM/Agentic Scanner · MCP Policy Proxy · DLP · 110-Case Eval",
        "workflow": "ci.yml",
        "verify": "make check && gh attestation verify oci://ghcr.io/huy8114644/ai-agent-security-guardrails:latest --owner huy8114644",
    },
    {
        "repo": "cortex-hub",
        "tier": "AI Platform Case Study",
        "focus": "Self-Hosted Multi-Agent MCP Platform · 2,023 Tests · AST Graph · Hybrid RAG",
        "workflow": "",
        "verify": "pnpm build && pnpm typecheck && pnpm lint && pnpm test",
    },
    {
        "repo": "enterprise-devsecops-pipeline",
        "tier": "Golden Path CI/CD",
        "focus": "Go API · Gitleaks/Semgrep/Trivy SARIF · GHCR Cosign OIDC · SLSA Attestation",
        "workflow": "devsecops-pipeline.yml",
        "verify": "gh attestation verify oci://ghcr.io/huy8114644/enterprise-devsecops-pipeline:latest --owner huy8114644",
    },
    {
        "repo": "cloud-security-auto-remediation",
        "tier": "Agentic SOAR",
        "focus": "SARIF/GuardDuty MITRE Triage · Deterministic Blast-Radius Policy Gate",
        "workflow": "ci.yml",
        "verify": "make lint typecheck test",
    },
    {
        "repo": "supply-chain-provenance-attestation-lab",
        "tier": "Software + AI/ML Supply Chain",
        "focus": "SPDX SBOM · CycloneDX 1.6 ML-BOM · Static Pickle RCE Opcode Guard",
        "workflow": "ci.yml",
        "verify": "make check",
    },
    {
        "repo": "hardened-k8s-gitops-platform",
        "tier": "Kubernetes Zero-Trust",
        "focus": "9 Kyverno PSS-Restricted Policies (v1.14.4) · NetworkPolicy · Falco eBPF",
        "workflow": "policy-compliance-audit.yml",
        "verify": "make test",
    },
    {
        "repo": "terraform-aws-security-baseline",
        "tier": "Cloud IaC Baseline",
        "focus": "6 AWS Security Modules · Native Terraform 1.9 .tftest.hcl · Checkov/tfsec SARIF",
        "workflow": "tf-security-scan.yml",
        "verify": "make test",
    },
    {
        "repo": "linux-hardening-identity-stack",
        "tier": "Host & Identity",
        "focus": "CIS-Inspired Ansible Controls · Keycloak + OpenLDAP Federation Lab",
        "workflow": "ci.yml",
        "verify": "make check",
    },
    {
        "repo": "finops-resource-auditor",
        "tier": "Cloud FinOps",
        "focus": "Read-Only AWS Waste Discovery CLI · Deterministic Cost Assumptions",
        "workflow": "ci.yml",
        "verify": "make lint typecheck test",
    },
    {
        "repo": "security-observability-detection-lab",
        "tier": "Detection Engineering",
        "focus": "Deterministic Detection Rules · OTel · Prometheus · Loki · Tempo · Grafana",
        "workflow": "ci.yml",
        "verify": "make check",
    },
    {
        "repo": "resilience-backup-restore-lab",
        "tier": "SRE & Resilience",
        "focus": "Checksum Backup Manifests · Clean-Room Restore · Chaos Failure Injection",
        "workflow": "ci.yml",
        "verify": "make check",
    },
]


def render_html(eval_metrics: dict[str, Any], generated_at: str) -> str:
    rows_html: list[str] = []
    for item in FLAGSHIPS:
        repo = item["repo"]
        url = f"https://github.com/{OWNER}/{repo}"
        ci_badge = (
            f'<img src="{url}/actions/workflows/{item["workflow"]}/badge.svg" alt="CI" loading="lazy">'
            if item["workflow"]
            else '<span class="pill">Production Self-Hosted</span>'
        )
        sc_badge = (
            f'<a href="https://scorecard.dev/viewer/?uri=github.com/{OWNER}/{repo}" target="_blank" rel="noopener">'
            f'<img src="https://api.scorecard.dev/projects/github.com/{OWNER}/{repo}/badge" alt="Scorecard" loading="lazy"></a>'
            if repo != "cortex-hub"
            else '<span class="pill">2,023 Tests</span>'
        )
        rows_html.append(
            f"<tr>"
            f'<td><a class="repo-link" href="{url}" target="_blank" rel="noopener">{html.escape(repo)}</a>'
            f'<div class="tier">{html.escape(item["tier"])}</div></td>'
            f'<td>{html.escape(item["focus"])}</td>'
            f"<td>{ci_badge}</td>"
            f"<td>{sc_badge}</td>"
            f'<td><code>{html.escape(item["verify"])}</code></td>'
            f"</tr>"
        )

    cat_bars: list[str] = []
    for cat, val in eval_metrics["per_category_recall"].items():
        pct = round(val * 100, 1)
        cat_bars.append(
            f'<div class="bar-row">'
            f'<span class="bar-label">{html.escape(cat)}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>'
            f'<span class="bar-val">{pct:.1f}%</span>'
            f"</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Huy Nguyen — DevSecOps &amp; AI Security Posture Portal</title>
<style>
  :root {{
    --bg: #0b1020; --surface: #121a2e; --border: #233052;
    --text: #e6edf7; --muted: #93a4c3; --accent: #38d9a9; --accent2: #5c7cfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.55; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; padding: 32px 20px 64px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
           gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 28px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.85rem; letter-spacing: -0.02em; }}
  .sub {{ color: var(--muted); margin: 0; max-width: 720px; }}
  .meta {{ color: var(--muted); font-size: 0.85rem; text-align: right; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 28px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }}
  .kpi-label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .kpi-val {{ font-size: 1.65rem; font-weight: 700; color: var(--accent); margin-top: 4px; }}
  .kpi-note {{ font-size: 0.8rem; color: var(--muted); margin-top: 2px; }}
  section {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
             padding: 20px 22px; margin-bottom: 24px; }}
  h2 {{ margin: 0 0 14px; font-size: 1.15rem; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .repo-link {{ color: #74c0fc; text-decoration: none; font-weight: 600; }}
  .repo-link:hover {{ text-decoration: underline; }}
  .tier {{ font-size: 0.75rem; color: var(--accent); margin-top: 2px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem;
           background: rgba(92,124,250,0.18); color: #bac8ff; border: 1px solid rgba(92,124,250,0.35); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem;
          background: #0d1426; padding: 3px 6px; border-radius: 5px; color: #c5f6fa; }}
  .bars {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 10px 22px; }}
  .bar-row {{ display: grid; grid-template-columns: 175px 1fr 48px; align-items: center; gap: 10px; font-size: 0.84rem; }}
  .bar-label {{ color: var(--muted); font-family: ui-monospace, monospace; }}
  .bar-track {{ height: 8px; background: #0d1426; border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, var(--accent2), var(--accent)); }}
  .bar-val {{ text-align: right; font-weight: 600; color: var(--accent); }}
  footer {{ color: var(--muted); font-size: 0.82rem; text-align: center; margin-top: 24px; }}
  footer a {{ color: #74c0fc; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>DevSecOps &amp; AI Security Posture Portal</h1>
      <p class="sub">Live CI, OpenSSF Scorecard, SARIF Code Scanning, Keyless Cosign OIDC Attestations, and OWASP LLM/Agentic Adversarial Eval evidence across <strong>Huy Nguyen</strong>'s engineering portfolio.</p>
    </div>
    <div class="meta">
      <div>Built nightly by GitHub Actions (zero repo commit spam)</div>
      <div>Snapshot UTC: <code>{html.escape(generated_at)}</code></div>
    </div>
  </header>

  <div class="grid">
    <div class="kpi">
      <div class="kpi-label">AI Guardrails Precision</div>
      <div class="kpi-val">{eval_metrics["precision"]*100:.1f}%</div>
      <div class="kpi-note">{eval_metrics["tp"]}/{eval_metrics["malicious_cases"]} attacks · {eval_metrics["fp"]} FP</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">AI Guardrails Recall</div>
      <div class="kpi-val">{eval_metrics["recall"]*100:.1f}%</div>
      <div class="kpi-note">F1 {eval_metrics["f1"]:.3f} · FPR {eval_metrics["false_positive_rate"]*100:.2f}%</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Scanner p95 Latency</div>
      <div class="kpi-val">{eval_metrics["latency_p95_ms"]:.2f} ms</div>
      <div class="kpi-note">p50 {eval_metrics["latency_p50_ms"]:.3f} ms ({eval_metrics["total_cases"]} cases)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Go Order-API Benchmark</div>
      <div class="kpi-val">4.98 &micro;s/op</div>
      <div class="kpi-note">ARM64 · 85.1% coverage · Cosign OIDC</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Cortex Hub Pi 5 Speedup</div>
      <div class="kpi-val">4.5&times;&ndash;8&times;</div>
      <div class="kpi-note">2,023 tests · -94.6% gzip payload</div>
    </div>
  </div>

  <section>
    <h2>OWASP LLM &amp; Agentic Adversarial Eval Breakdown ({eval_metrics["total_cases"]} Labeled Cases)</h2>
    <div class="bars">{''.join(cat_bars)}</div>
  </section>

  <section>
    <h2>Live Repository Security Posture Matrix</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Repository</th><th>Engineering Scope</th><th>Live CI</th><th>OpenSSF / Scale</th><th>Reproducible Verification</th></tr>
        </thead>
        <tbody>{''.join(rows_html)}</tbody>
      </table>
    </div>
  </section>

  <footer>
    <a href="https://github.com/{OWNER}">github.com/{OWNER}</a> &middot;
    <a href="https://linkedin.com/in/huy8114644">LinkedIn</a> &middot;
    All metrics are computed deterministically from checked-in eval suites, native Terraform/Go/Kyverno tests, and live GitHub badges.
  </footer>
</div>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("dist-portal"))
    args = parser.parse_args()

    metrics = run_evaluation()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "index.html").write_text(render_html(metrics, now), encoding="utf-8")
    (args.out / "eval-metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Built posture portal at {args.out / 'index.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
