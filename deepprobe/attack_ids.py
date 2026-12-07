"""
One source of truth for MITRE ATT&CK technique and tactic names.

Every technique ID shown anywhere in DeepProbe (UI, reports, Ask AI) is resolved here from
the local ATT&CK copy (attack/software_techniques.json).  An ID that does not resolve is
dropped rather than shown with a guessed name.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

MAP_FILE = Path(__file__).resolve().parent.parent / "attack" / "software_techniques.json"
ID_RX = re.compile(r"\b(TA\d{4}|T\d{4}(?:\.\d{3})?)\b")


@lru_cache(maxsize=1)
def _data() -> Dict[str, Dict[str, str]]:
    try:
        d = json.loads(MAP_FILE.read_text(encoding="utf-8"))
    except Exception:
        d = {}
    return {"techniques": d.get("technique_names", {}), "descriptions": d.get("technique_descriptions", {}),
            "tactics": d.get("tactic_names", {}), "tech_tactics": d.get("technique_tactics", {})}


def reload() -> None:
    _data.cache_clear()


def name(tid: str) -> str:
    """Canonical name, or '' when the ID is not a current ATT&CK technique/tactic."""
    t = str(tid).strip().upper()
    d = _data()
    return d["tactics"].get(t, "") if t.startswith("TA") else d["techniques"].get(t, "")


def description(tid: str) -> str:
    return _data()["descriptions"].get(str(tid).strip().upper(), "")


def validate(ids: Iterable[str]) -> Tuple[List[str], List[str]]:
    """(valid IDs in order, unknown IDs).  With no local map every ID is treated as unknown."""
    valid, unknown = [], []
    for t in ids or []:
        t = str(t).strip().upper()
        (valid if name(t) else unknown).append(t)
    return list(dict.fromkeys(valid)), list(dict.fromkeys(unknown))


def label(tid: str) -> str:
    """'T1059 Command and Scripting Interpreter' (ID alone if unknown)."""
    n = name(tid)
    return f"{tid} {n}" if n else str(tid)


def describe(ids: Iterable[str]) -> List[Dict[str, str]]:
    valid, _ = validate(ids)
    return [{"id": t, "name": name(t), "description": description(t)} for t in valid]


def normalise_text(text: str, allowed: Iterable[str]) -> Tuple[str, List[str]]:
    """
    Replace every ATT&CK ID in free text (e.g. AI output) with 'ID (canonical name)', dropping any
    name the writer attached to it.  IDs not in ``allowed`` are reported so the caller can remove
    the sentence.  Returns (text, disallowed IDs found).
    """
    allowed_set = {a.upper() for a in allowed or []}
    bad: List[str] = []

    def repl(m: re.Match) -> str:
        tid = m.group(1).upper()
        if tid not in allowed_set or not name(tid):
            bad.append(tid)
            return tid
        return f"{tid} ({name(tid)})"

    # ID followed by an optional writer-supplied name in brackets or after a colon/dash
    pattern = re.compile(r"\b(TA\d{4}|T\d{4}(?:\.\d{3})?)\b(?:\s*\([^)]{0,80}\)|\s*[:\-–]\s*[A-Z][\w /&'-]{2,60}"
                         r"(?=[.,;\n]|$))?")
    return pattern.sub(repl, text or ""), list(dict.fromkeys(bad))


def kind(tid: str) -> str:
    """'tactic', 'technique', 'sub-technique' or '' (unknown)."""
    t = str(tid).strip().upper()
    if not name(t):
        return ""
    return "tactic" if t.startswith("TA") else "sub-technique" if "." in t else "technique"


def tactics_of(tid: str) -> List[str]:
    return _data()["tech_tactics"].get(str(tid).strip().upper(), [])


def techniques_only(ids: Iterable[str]) -> List[str]:
    """Valid technique / sub-technique IDs; tactics and unknown IDs are dropped."""
    return [t for t in validate(ids)[0] if kind(t) in ("technique", "sub-technique")]
