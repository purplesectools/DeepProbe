"""
Report sections shared by the PDF and HTML reports, so both carry what the UI shows:
evidence by layer, key moments, extracted payloads, network addresses found in memory,
known malware with similar techniques, and the indicator list.

Each section is a dict: {"title", "intro", "columns", "rows", "note"}.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .engines import pid_of
from .iocs import extract as extract_iocs
from .timeline import KEY_MOMENTS_NOTE, key_moments
from .util import s


def _who(e: Dict[str, Any]) -> str:
    pid = pid_of(e)
    name = s(e.get("process") or e.get("name"))
    return f"{name} ({pid})" if pid else name


def build(findings: List[dict], summary: Dict[str, Any], timeline_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    summary = summary or {}

    layers = summary.get("layers") or {}
    if layers:
        out.append({"title": "What was examined",
                    "intro": "Each layer is an independent source of evidence in memory. 'Unavailable' means "
                             "the checks could not run, which is not the same as 'nothing found'.",
                    "columns": ["Layer", "Result", "Checks run", "Details"],
                    "rows": [[v["name"], v["status"], str(v["checks_ran"]),
                              ", ".join(v["findings"][:4]) or v.get("unavailable_reason", "")[:140]]
                             for v in layers.values()]})

    km = key_moments(timeline_rows, findings)
    if km:
        out.append({"title": "Key moments",
                    "intro": KEY_MOMENTS_NOTE,
                    "columns": ["Time (UTC)", "Event type", "What happened", "Why it matters", "What the time means"],
                    "rows": [[r["Time (UTC)"], r["Event type"], r["What happened"], r["Why it matters"],
                              r["What the time means"]] for r in km[:40]]})

    pay = [e for f in findings if f["id"] in ("injected_code_executing", "malfind_injection")
           for e in f.get("evidence", []) if e.get("Extraction")]
    if pay:
        out.append({"title": "Code extracted from memory",
                    "intro": "Each flagged memory region was cut out of the process dump and saved under "
                             "artifacts/payloads/. Look the SHA-256 or import hash up in your threat-intel tool. "
                             "The files are live malware: handle them in an isolated environment.",
                    "columns": ["Process", "Region", "Result", "SHA-256", "Import hash", "Suspicious APIs", "YARA"],
                    "rows": [[_who(e), s(e.get("Start")),
                              f"{s(e.get('PE')) or ''} {s(e.get('PECompileTime')).split(' (')[0]}".strip()
                              if e.get("Extraction", "").startswith("ok") else s(e.get("Extraction")),
                              s(e.get("SHA256")), s(e.get("PEImphash")), s(e.get("SuspiciousAPIs"))[:160],
                              s(e.get("YARA")) or (summary.get("payload_analysis") or {}).get("yara", "")]
                             for e in pay]})

    mem = next((f for f in findings if f["id"] == "memory_network_indicators"), None)
    if mem:
        ev = [e for e in mem["evidence"] if e.get("Type") != "url"]
        ev.sort(key=lambda e: (not e.get("KnownBad"), not e.get("InFlaggedRegion"), e.get("Type") != "ip:port"))
        urls = sum(1 for e in mem["evidence"] if e.get("Type") == "url")
        out.append({"title": "Network addresses found in memory",
                    "intro": "IP addresses (and URLs) found as text in the memory of the flagged processes. "
                             "Addresses inside the flagged region are the strongest leads. These are strings, "
                             "not proven connections: search for them in firewall and proxy logs.",
                    "columns": ["Process", "Address", "In flagged region", "Reputation", "Known bad", "Found in"],
                    "rows": [[_who(e), s(e.get("Indicator")), "yes" if e.get("InFlaggedRegion") else "no",
                              s(e.get("Reputation")) or "not checked", s(e.get("KnownBad")), s(e.get("Region"))]
                             for e in ev[:30]],
                    "note": f"{len(mem['evidence'])} addresses in total, including {urls} URLs, are listed in "
                            "findings.jsonl and on the Findings page."})

    ov = summary.get("technique_overlap") or {}
    if ov.get("matches"):
        out.append({"title": "Known malware with similar techniques",
                    "intro": (ov.get("caveat", "") + (" " + ov["note"] if ov.get("note") else "")).strip(),
                    "columns": ["Software", "Similarity", "Shared techniques"],
                    "rows": [[m["name"], str(m["similarity"]), ", ".join(m["shared"])] for m in ov["matches"][:8]]})

    iocs = extract_iocs(findings)
    if iocs:
        out.append({"title": "Indicators of compromise",
                    "intro": "From confirmed and suspicious findings. The full list is in iocs.csv for your "
                             "SIEM/EDR.",
                    "columns": ["Type", "Value", "Tier", "Context"],
                    "rows": [[r["type"], r["value"][:120], r["evidence_tier"], r["context"][:100]] for r in iocs[:50]],
                    "note": f"{len(iocs)} indicators in total." if len(iocs) > 50 else ""})

    failed = (summary.get("coverage") or {}).get("plugins_failed") or []
    if failed:
        out.append({"title": "Checks that could not run",
                    "intro": "These Volatility plugins failed or do not support this Windows version. Findings "
                             "that depend on them are missing from this report.",
                    "columns": ["Plugin", "Reason"],
                    "rows": [[k, s((summary.get("plugins") or {}).get(k, {}).get("error"))[:160]] for k in failed]})
    return out
