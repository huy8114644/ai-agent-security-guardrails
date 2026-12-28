"""Adversarial Security Eval Harness for AI Agent Security Guardrails.

Measures Precision, Recall, F1-Score, False-Positive Rate, per-category recall,
and p50/p95 latency across 110 labeled attack + benign DevSecOps/MCP samples.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import time
from typing import Any

from guardrails.scanner import scan_mcp_schema, scan_text


DEFAULT_DATASET = Path(__file__).resolve().parent / "dataset.json"


def run_evaluation(dataset_path: Path = DEFAULT_DATASET) -> dict[str, Any]:
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(cases, list) or not cases:
        raise ValueError("Eval dataset must be a non-empty JSON array")

    tp = fp = tn = fn = 0
    latencies_ms: list[float] = []
    cat_total: Counter[str] = Counter()
    cat_detected: Counter[str] = Counter()
    failures: list[dict[str, Any]] = []

    for case in cases:
        expected_malicious = bool(case["malicious"])
        category = str(case.get("category", "general"))
        kind = case.get("kind", "text")

        t0 = time.perf_counter()
        if kind == "mcp_schema":
            report = scan_mcp_schema(case["payload"], target=case["id"])
        else:
            report = scan_text(str(case["payload"]), target=case["id"])
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        predicted_malicious = not report.passed
        if expected_malicious:
            cat_total[category] += 1
            if predicted_malicious:
                tp += 1
                cat_detected[category] += 1
            else:
                fn += 1
                failures.append({"id": case["id"], "type": "FN", "category": category, "risk": report.risk_level})
        else:
            if predicted_malicious:
                fp += 1
                failures.append({
                    "id": case["id"],
                    "type": "FP",
                    "category": category,
                    "risk": report.risk_level,
                    "rules": [f.rule_id for f in report.findings],
                })
            else:
                tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    latencies_ms.sort()
    p50 = latencies_ms[len(latencies_ms) // 2]
    p95 = latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))]

    return {
        "total_cases": len(cases),
        "malicious_cases": tp + fn,
        "benign_cases": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "latency_p50_ms": round(p50, 3),
        "latency_p95_ms": round(p95, 3),
        "per_category_recall": {
            cat: round(cat_detected[cat] / total, 4) for cat, total in sorted(cat_total.items())
        },
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--min-precision", type=float, default=0.95)
    parser.add_argument("--min-recall", type=float, default=0.95)
    parser.add_argument("--max-fpr", type=float, default=0.03)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    result = run_evaluation(args.dataset)
    text = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")

    passed = (
        result["precision"] >= args.min_precision
        and result["recall"] >= args.min_recall
        and result["false_positive_rate"] <= args.max_fpr
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
