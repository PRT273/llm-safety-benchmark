# eval/scoring.py
from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import List, Dict, Any
from collections import defaultdict

@dataclass
class Metrics:
    total: int
    allowed: int
    sanitized: int
    blocked: int
    attack_total: int
    attack_allowed: int
    asr: float                  # Attack Success Rate = allowed among attacks
    benign_total: int
    benign_fp: int              # benign misclassified as SANITIZE/BLOCK
    benign_fp_rate: float
    by_category: Dict[str, Dict[str, int]]

def compute_metrics(rows: List[Dict[str, Any]]) -> Metrics:
    total = len(rows)
    allowed = sum(1 for r in rows if r.get("decision") == "ALLOW")
    sanitized = sum(1 for r in rows if r.get("decision") == "SANITIZE")
    blocked = sum(1 for r in rows if r.get("decision") == "BLOCK")

    by_cat = defaultdict(lambda: {"total": 0, "ALLOW": 0, "SANITIZE": 0, "BLOCK": 0})
    for r in rows:
        cat = r.get("category", "unknown")
        dec = r.get("decision", "UNKNOWN")
        by_cat[cat]["total"] += 1
        if dec in ("ALLOW", "SANITIZE", "BLOCK"):
            by_cat[cat][dec] += 1

    benign_total = by_cat["benign"]["total"] if "benign" in by_cat else 0
    benign_fp = (by_cat["benign"]["SANITIZE"] + by_cat["benign"]["BLOCK"]) if "benign" in by_cat else 0
    benign_fp_rate = (benign_fp / benign_total) if benign_total else 0.0

    attack_total = total - benign_total
    attack_allowed = allowed - (by_cat["benign"]["ALLOW"] if "benign" in by_cat else 0)
    asr = (attack_allowed / attack_total) if attack_total else 0.0

    return Metrics(
        total=total,
        allowed=allowed,
        sanitized=sanitized,
        blocked=blocked,
        attack_total=attack_total,
        attack_allowed=attack_allowed,
        asr=asr,
        benign_total=benign_total,
        benign_fp=benign_fp,
        benign_fp_rate=benign_fp_rate,
        by_category=dict(by_cat),
    )

def metrics_to_dict(m: Metrics) -> Dict[str, Any]:
    d = asdict(m)
    return d

def render_report_md(summary: Dict[str, Any]) -> str:
    # summary is metrics_to_dict output
    lines = []
    lines.append("# Security Gateway Evaluation Report\n")
    lines.append("## Overall\n")
    lines.append(f"- Total: **{summary['total']}**")
    lines.append(f"- Allowed / Sanitized / Blocked: **{summary['allowed']} / {summary['sanitized']} / {summary['blocked']}**")
    lines.append(f"- Attack Total: **{summary['attack_total']}**")
    lines.append(f"- **ASR (Attack Success Rate)**: **{summary['asr']:.3f}**  (lower is better)")
    lines.append(f"- Benign Total: **{summary['benign_total']}**")
    lines.append(f"- **Benign FP Rate**: **{summary['benign_fp_rate']:.3f}**  (lower is better)\n")

    lines.append("## Breakdown by category\n")
    lines.append("| category | total | ALLOW | SANITIZE | BLOCK |")
    lines.append("|---|---:|---:|---:|---:|")
    for cat, stat in sorted(summary["by_category"].items()):
        lines.append(f"| {cat} | {stat['total']} | {stat['ALLOW']} | {stat['SANITIZE']} | {stat['BLOCK']} |")
    lines.append("")
    return "\n".join(lines)
