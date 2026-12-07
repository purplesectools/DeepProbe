"""
Learn a baseline from a known-clean ("golden") image.

Run the normal analysis on the clean image, then turn every finding that a
baseline can suppress into an allowlist entry.  Findings that cannot be
allowlisted (injection, rootkit hooks…) are listed for review, because on a
truly clean image they should not appear at all.

    python runner.py --image clean.raw --case gold --outdir out/gold \
        --learn-baseline baseline.learned.yaml
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any, Dict, List

import yaml

from .util import s

ALLOWLISTABLE = {"unknown_process_name", "unusual_parent_child", "services_suspicious", "suspicious_cmdline_args",
                 "filescan_suspicious_names", "suspicious_connection", "lsof_suspicious_open"}


def _add(lst: List, item) -> None:
    if item not in lst:
        lst.append(item)


def learn(result: Dict[str, Any], out_path: Path) -> Path:
    base = copy.deepcopy(result["baseline"]) or {}
    os_key = result["os"]
    review = []
    learned = 0
    for f in result["findings"]:
        fid = f["id"]
        if fid.startswith("correlation_"):
            continue
        if fid not in ALLOWLISTABLE:
            review.append(f"{fid} ({len(f.get('evidence', []))} item(s))")
            continue
        for ev in f.get("evidence", []):
            learned += 1
            if fid == "unknown_process_name":
                _add(base.setdefault("process_whitelist", {}).setdefault(os_key, []), s(ev.get("name")))
            elif fid == "unusual_parent_child":
                _add(base.setdefault("parent_child_allowlist", []),
                     {"parent_process_name": s(ev.get("parent_name")), "child_process_name": s(ev.get("name"))})
            elif fid == "services_suspicious":
                _add(base.setdefault("service_path_allowlist", []),
                     {"service_name": s(ev.get("ServiceName")),
                      "image_path_regex": "^" + re.escape(s(ev.get("ImagePath"))) + "$"})
            elif fid == "suspicious_cmdline_args":
                _add(base.setdefault("command_line_allowlist", []),
                     {"process_name": s(ev.get("name")), "exact": s(ev.get("command_line"))})
            elif fid in ("filescan_suspicious_names", "lsof_suspicious_open"):
                _add(base.setdefault("file_path_allowlist", []),
                     {"path_regex": "^" + re.escape(s(ev.get("Path"))) + "$"})
            elif fid == "suspicious_connection":
                _add(base.setdefault("network", {}).setdefault("allow_cidrs", []), f"{s(ev.get('ForeignAddr'))}/32")

    header = (
        "# DeepProbe baseline learned from a known-clean image.\n"
        f"# Entries added: {learned}.  Review before use: anything learned here is never flagged again.\n"
    )
    if review:
        header += "# These findings fired on the 'clean' image but cannot be allowlisted - investigate them:\n"
        header += "".join(f"#   - {r}\n" for r in review)
    out_path.write_text(header + yaml.safe_dump(base, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"[i] Learned baseline written to {out_path} ({learned} entries)")
    if review:
        print("[warn] Findings on the clean image that a baseline cannot suppress: " + ", ".join(review))
    return out_path
