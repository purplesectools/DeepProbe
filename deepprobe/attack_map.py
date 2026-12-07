"""
Which known malware/tools document the techniques this scan observed?

Uses a local copy of MITRE ATT&CK's software-to-technique mapping
(attack/software_techniques.json, refreshed with tools/update_attack_map.py) plus your own
entries in attack/custom_map.yaml.  Nothing leaves the machine.

This is a lead generator, not attribution.  Techniques such as Process Injection are used by
hundreds of families, so rarer techniques are weighted more (inverse document frequency) and
every result lists exactly which observed techniques it shares.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent / "attack"
CAVEAT = ("Technique overlap is a lead, not attribution: many families share common techniques, and a memory "
          "image shows only part of what malware does. Confirm with file hashes, YARA or threat-intel lookups.")


ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
STATUS_FILE = BASE_DIR / ".update_status.json"
_lock = threading.Lock()


def _ext_id(obj: dict) -> str:
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r["external_id"]
    return ""


def convert(bundle: dict) -> dict:
    """MITRE ATT&CK STIX bundle -> compact software->techniques map."""
    objs = bundle["objects"]
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    techniques = {o["id"]: (_ext_id(o), o.get("name", "")) for o in live if o["type"] == "attack-pattern"}
    software = {o["id"]: o for o in live if o["type"] in ("malware", "tool")}
    version = next((o.get("x_mitre_version", "") for o in objs if o["type"] == "x-mitre-collection"), "")
    out: Dict[str, Any] = {}
    for r in live:
        if r["type"] != "relationship" or r.get("relationship_type") != "uses":
            continue
        sw, tech = software.get(r["source_ref"]), techniques.get(r["target_ref"])
        if not sw or not tech or not tech[0]:
            continue
        entry = out.setdefault(_ext_id(sw), {"name": sw["name"], "type": sw["type"],
                                             "aliases": [a for a in sw.get("x_mitre_aliases", []) if a != sw["name"]],
                                             "platforms": sw.get("x_mitre_platforms", []), "techniques": []})
        if tech[0] not in entry["techniques"]:
            entry["techniques"].append(tech[0])
    for e in out.values():
        e["techniques"].sort()
    names = {tid: name for tid, name in techniques.values() if tid}
    # Sub-techniques are named "Parent: Child" so a name never reads out of context.
    full = {tid: (f"{names[tid.split('.')[0]]}: {n}" if "." in tid and tid.split(".")[0] in names else n)
            for tid, n in names.items()}
    import re as _re
    descs = {}
    for o in live:
        if o["type"] == "attack-pattern" and _ext_id(o):
            d = _re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
            d = _re.sub(r"<[^>]+>|\[([^\]]+)\]\([^)]*\)", lambda m: m.group(1) or "", d).strip()
            descs[_ext_id(o)] = (d.split(". ")[0].strip().rstrip(".") + ".")[:300] if d else ""
    tactics = {_ext_id(o): o.get("name", "") for o in live if o["type"] == "x-mitre-tactic" and _ext_id(o)}
    short = {o.get("x_mitre_shortname"): _ext_id(o) for o in live if o["type"] == "x-mitre-tactic"}
    tech_tactics = {}
    for o in live:
        if o["type"] == "attack-pattern" and _ext_id(o):
            tech_tactics[_ext_id(o)] = sorted({short[k["phase_name"]] for k in o.get("kill_chain_phases", [])
                                               if k.get("kill_chain_name") == "mitre-attack"
                                               and k.get("phase_name") in short})
    return {"source": "MITRE ATT&CK Enterprise", "attack_version": version, "software": out,
            "technique_names": dict(sorted(full.items())), "technique_descriptions": dict(sorted(descs.items())),
            "tactic_names": dict(sorted(tactics.items())), "technique_tactics": dict(sorted(tech_tactics.items()))}


def update_status(base_dir: Path = BASE_DIR) -> Dict[str, Any]:
    try:
        st = json.loads((base_dir / ".update_status.json").read_text(encoding="utf-8"))
    except Exception:
        st = {}
    f = base_dir / "software_techniques.json"
    if not st.get("last_ok_utc") and f.exists():
        # no download yet in this install: report the age of the shipped copy instead of "never"
        st["last_ok_utc"] = time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(f.stat().st_mtime)) + " (local copy)"
    return st


def update(base_dir: Path = BASE_DIR, max_age_hours: float = 24, timeout: int = 120,
           url: str = ATTACK_URL) -> Dict[str, Any]:
    """
    Refresh attack/software_techniques.json from MITRE if it is older than max_age_hours.
    Never raises; the old file stays in place if anything fails.  Only public MITRE data is
    downloaded - nothing about the case is sent.  Disable with DEEPPROBE_NO_ATTACK_UPDATE=1.
    """
    status = update_status(base_dir)
    if os.environ.get("DEEPPROBE_NO_ATTACK_UPDATE"):
        return {**status, "state": "disabled (DEEPPROBE_NO_ATTACK_UPDATE)"}
    if not _lock.acquire(blocking=False):
        return {**status, "state": "update already running"}
    try:
        target = base_dir / "software_techniques.json"
        if target.exists() and time.time() - target.stat().st_mtime < max_age_hours * 3600:
            return {**status, "state": "up to date"}
        status.update({"last_try_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                data = convert(json.load(resp))
            if not data["software"]:
                raise ValueError("download contained no software entries")
            tmp = target.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
            tmp.replace(target)
            status.update({"last_ok_utc": status["last_try_utc"], "attack_version": data["attack_version"],
                           "software": len(data["software"]), "error": ""})
            status["state"] = "updated"
        except Exception as e:
            status.update({"error": f"{e.__class__.__name__}: {e}"[:300]})
            status["state"] = "update failed; using the existing copy"
        try:
            (base_dir / ".update_status.json").write_text(json.dumps(status, indent=1), encoding="utf-8")
        except OSError:
            pass
        return status
    finally:
        _lock.release()


def update_in_background(base_dir: Path = BASE_DIR, max_age_hours: float = 24) -> threading.Thread:
    """Start update() in a daemon thread and return it (join it with a timeout before you need the data)."""
    t = threading.Thread(target=update, args=(base_dir, max_age_hours), daemon=True, name="attack-update")
    t.start()
    return t


def _expand(techs) -> set:
    out = set()
    for t in techs or []:
        t = str(t).strip().upper()
        if t.startswith("T") and not t.startswith("TA"):
            out.add(t)
            out.add(t.split(".")[0])
    return out


def load(base_dir: Path = BASE_DIR) -> Dict[str, Any]:
    data: Dict[str, Any] = {"software": {}, "technique_names": {}, "attack_version": "", "custom": 0}
    p = base_dir / "software_techniques.json"
    if p.exists():
        data.update(json.loads(p.read_text(encoding="utf-8")))
    c = base_dir / "custom_map.yaml"
    if c.exists():
        for i, fam in enumerate((yaml.safe_load(c.read_text(encoding="utf-8")) or {}).get("families") or []):
            if fam.get("name") and fam.get("techniques"):
                data["software"][f"CUSTOM-{i + 1}"] = {"name": fam["name"], "type": fam.get("type", "malware"),
                                                       "aliases": fam.get("aliases", []),
                                                       "techniques": fam["techniques"], "custom": True,
                                                       "notes": fam.get("notes", ""), "source": fam.get("source", "")}
                data["custom"] += 1
    return data


GENERIC_SHARE = 0.20        # a technique documented for more than 20% of software is "generic"


def observed_techniques(findings: List[dict]) -> Dict[str, List[str]]:
    """
    Technique -> finding ids, only from confident mappings: confirmed or suspicious findings whose mapping
    confidence is medium or high (observed behaviour, or inferred from a confirmed finding).  Tactics, unknown
    IDs, context findings and low-confidence mappings never feed the comparison.
    """
    from .attack_mapping import map_finding
    from . import attack_ids
    out: Dict[str, List[str]] = {}
    for f in findings:
        if f["id"].startswith("correlation_") or f.get("tier") == "context":
            continue
        for m in f.get("attack_mappings") or map_finding(f):
            if m.get("confidence") in ("medium", "high") and attack_ids.kind(m["technique"]) in ("technique",
                                                                                               "sub-technique"):
                out.setdefault(m["technique"], []).append(f["id"])
    return out


def similar(findings: List[dict], top: int = 8, min_shared: int = 2, data: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """
    Known software whose documented techniques overlap the confidently observed ones.  The overlap score is
    an IDF-weighted share of the observed techniques (exact match = 1, parent-only match = 0.5); it is not a
    probability that the image contains that software.
    """
    data = data or load()
    sw = data.get("software", {})
    obs = observed_techniques(findings)
    result: Dict[str, Any] = {"attack_version": data.get("attack_version", ""), "custom_entries": data.get("custom", 0),
                              "observed": sorted(obs), "observed_from": obs, "matches": [], "caveat": CAVEAT,
                              "score_meaning": "Overlap score 0-1: how much of what was observed this software is "
                                               "documented to do, rare techniques weighted more. Not a probability "
                                               "and not attribution."}
    if not sw:
        result["note"] = "No ATT&CK mapping installed: run python tools/update_attack_map.py"
        return result
    if len(obs) < min_shared:
        result["note"] = (f"Only {len(obs)} technique(s) observed with medium or high confidence: too little to "
                          "compare against known software.")
        return result
    sets = {sid: _expand(e.get("techniques")) for sid, e in sw.items()}
    n = len(sets)
    df: Dict[str, int] = {}
    for st in sets.values():
        for t in st:
            df[t] = df.get(t, 0) + 1
    idf = {t: math.log((n + 1) / (1 + df.get(t, 0))) for t in _expand(obs)}
    generic = sorted(t for t in obs if df.get(t, 0) / n > GENERIC_SHARE or df.get(t.split(".")[0], 0) / n > GENERIC_SHARE)
    result["generic_techniques"] = generic
    result["technique_prevalence"] = {t: round(df.get(t, 0) / n * 100) for t in obs}
    total = sum(idf[t] for t in obs) or 1.0
    scored = []
    for sid, st in sets.items():
        documented = {str(x).upper() for x in sw[sid].get("techniques", [])}
        exact = sorted(t for t in obs if t in documented)
        parent = sorted(t for t in obs if t not in exact and t.split(".")[0] in st)
        if len(exact) + len(parent) < min_shared:
            continue
        sc = (sum(idf[t] for t in exact) + 0.5 * sum(idf[t] for t in parent)) / total
        e = sw[sid]
        distinctive = [t for t in exact if t not in generic]
        scored.append({"id": sid, "name": e["name"], "type": e.get("type", ""), "aliases": e.get("aliases", [])[:4],
                       "similarity": round(sc, 2), "exact": exact, "parent_only": parent,
                       "shared": exact + [t + " (parent only)" for t in parent],
                       "shared_names": [data.get("technique_names", {}).get(t, t) for t in exact + parent],
                       "distinctive_matches": distinctive,
                       "observed_count": len(obs), "documented_techniques": len(documented),
                       "custom": bool(e.get("custom")), "notes": e.get("notes", ""),
                       "url": "" if e.get("custom") else f"https://attack.mitre.org/software/{sid}/"})
    scored.sort(key=lambda x: (-x["similarity"], -len(x["distinctive_matches"]), x["documented_techniques"]))
    result["matches"] = scored[:top]
    result["candidates_with_overlap"] = len(scored)
    top_score = scored[0]["similarity"] if scored else 0
    ties = sum(1 for x in scored if x["similarity"] == top_score)
    distinctive_any = any(x["distinctive_matches"] for x in scored[:top])
    result["discriminating"] = bool(scored) and ties <= 3 and len(scored) <= 50 and distinctive_any
    if scored and not result["discriminating"]:
        why = []
        if len(scored) > 50:
            why.append(f"{len(scored)} known families/tools share at least {min_shared} of these techniques")
        if ties > 3:
            why.append(f"{ties} tie for the best score")
        if not distinctive_any:
            why.append("every shared technique is generic (documented for more than "
                       f"{int(GENERIC_SHARE * 100)}% of known software: {', '.join(generic)})")
        result["note"] = ("Not discriminating: " + "; ".join(why) + ". These techniques cannot narrow down the "
                          "family; use hashes, YARA or IOC matches instead.")
    return result
