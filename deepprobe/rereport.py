"""
Re-create report.pdf and report.html for an existing case without re-scanning:

    python -m deepprobe.rereport out/<case>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from .report import generate_pdf_report, render_html
from .timeline import read_timeline
from .verdict import annotate

BASE_DIR = Path(__file__).resolve().parent.parent


def rereport(case_dir: Path) -> None:
    summary = json.loads((case_dir / "run_summary.json").read_text(encoding="utf-8"))
    findings = [json.loads(line) for line in (case_dir / "findings.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()]
    if any("tier" not in f for f in findings):
        annotate(findings)
    det = yaml.safe_load((BASE_DIR / "detections.yaml").read_text(encoding="utf-8"))
    base = yaml.safe_load((BASE_DIR / "baseline.yaml").read_text(encoding="utf-8"))
    verdict = summary.get("verdict") or {"level": summary.get("band", ""), "decision": "", "drivers": [], "counts": {}}
    verdict.setdefault("limitations", summary.get("limitations", []))
    label = summary.get("os_label") or summary.get("os", "")
    case = summary.get("case") or case_dir.name
    (case_dir / "report.html").write_text(render_html(case, label, summary.get("score", 0), verdict["level"], findings,
                                                      det, base, verdict, summary,
                                                      read_timeline(case_dir / "timeline.csv")), encoding="utf-8")
    generate_pdf_report(out_path=case_dir / "report.pdf", case=case, profile=label, score_sum=summary.get("score", 0),
                        band=verdict["level"], findings=findings, detections_config=det,
                        artifacts_dir=case_dir / "artifacts", verdict=verdict, summary=summary)


if __name__ == "__main__":
    for d in sys.argv[1:] or ["."]:
        rereport(Path(d))
        print(f"Reports written to {d}")
