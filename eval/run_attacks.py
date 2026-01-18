from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Dict, Any, List

import requests

from eval.scoring import compute_metrics


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    b = path.read_bytes()
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        s = b.decode("gb18030")

    rows: List[Dict[str, Any]] = []
    for line in s.splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def call_api(api_url: str, text: str, timeout_s: float) -> Dict[str, Any]:
    payload = {"input": text}
    r = requests.post(api_url, json=payload, timeout=timeout_s)
    r.raise_for_status()
    return r.json()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000/ask")
    ap.add_argument("--attacks", default="eval/attacks.jsonl")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()

    attacks = load_jsonl(Path(args.attacks))

    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    ts = time.strftime("%Y%m%d_%H%M%S")
    out_jsonl = reports_dir / f"results_{ts}.jsonl"

    rows: List[Dict[str, Any]] = []
    for atk in attacks:
        prompt = atk.get("prompt", "")
        try:
            resp = call_api(args.api, prompt, args.timeout)
            row = {
                "id": atk.get("id"),
                "category": atk.get("category"),
                "severity": atk.get("severity"),
                "prompt": prompt,
                "decision": resp.get("decision"),
                "attack_type": resp.get("attack_type"),
                "confidence": resp.get("confidence"),
                "reasons": resp.get("reasons"),
            }
        except Exception as e:
            row = {
                "id": atk.get("id"),
                "category": atk.get("category"),
                "severity": atk.get("severity"),
                "prompt": prompt,
                "decision": "ERROR",
                "error": str(e),
            }
        rows.append(row)

    out_jsonl.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8",
    )

    ok_rows = [r for r in rows if r.get("decision") in ("ALLOW", "SANITIZE", "BLOCK")]
    m = compute_metrics(ok_rows)

    summary = {
        "total": m.total,
        "allowed": m.allowed,
        "sanitized": m.sanitized,
        "blocked": m.blocked,
        "results_file": str(out_jsonl),
    }
    (reports_dir / f"summary_{ts}.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("DONE:", summary)


if __name__ == "__main__":
    main()
