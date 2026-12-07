"""
Linking findings into attack chains, and scoring.

Tiers:
  strong  - the same PID appears in a primary and a secondary finding
  medium  - a primary PID is the parent or child of a secondary PID
            (uses the full process table, not just findings that carry a PPID)
  weak    - both sides are present in the image with no process link

A correlation rule's score contribution is scaled by its best chain's confidence,
so co-presence alone can no longer push an image to Critical.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from .engines import pid_of

CONFIDENCE_MULTIPLIER = {"strong": 1.0, "medium": 0.6, "weak": 0.25, "system_wide": 0.6}

# Findings that only say "not in the baseline": they describe identity, not behaviour, so a
# same-process link to them corroborates less than a link between two behaviours.
WEAK_CORROBORATION = {"unknown_process_name"}
_CONF_ORDER = ["strong", "medium", "system_wide", "weak"]


def _chain_item(f: dict, evidence: list, **extra) -> dict:
    item = {"finding_id": f["id"], "title": f.get("title", f["id"]), "evidence": evidence,
            "time_utc": f.get("time_utc", "unknown"), "tier": f.get("tier", ""), "mitre": f.get("mitre", [])}
    item.update(extra)
    return item


def correlate(all_findings: List[dict], pairs: List[dict], ppid: Dict[str, str]) -> List[dict]:
    results: List[dict] = []
    for pair in pairs or []:
        primary, secondary = set(pair.get("primary_ids", [])), set(pair.get("secondary_ids", []))
        ids = primary | secondary
        involved = [f for f in all_findings if f["id"] in ids and f.get("evidence")]
        by_pid: Dict[str, Dict[str, list]] = {}
        host_wide: List[dict] = []
        for f in involved:
            with_pid = [e for e in f["evidence"] if pid_of(e)]
            without = [e for e in f["evidence"] if not pid_of(e)]
            for e in with_pid:
                by_pid.setdefault(f["id"], {}).setdefault(pid_of(e), []).append(e)
            if without and not with_pid:
                host_wide.append(_chain_item(f, without[:5]))

        def pids(group):
            out = set()
            for fid in group:
                out |= set(by_pid.get(fid, {}))
            return out

        p_pids, s_pids = pids(primary), pids(secondary)
        chains: List[dict] = []

        for pid in sorted(p_pids & s_pids, key=lambda x: int(x)):
            chain = [_chain_item(f, by_pid[f["id"]][pid]) for f in involved
                     if pid in by_pid.get(f["id"], {})]
            sec_here = {fid for fid in secondary if pid in by_pid.get(fid, {})}
            weak = sec_here <= WEAK_CORROBORATION
            item = {"correlated_pid": pid, "correlated_findings": chain + host_wide,
                    "correlated_rule_ids": sorted(c["finding_id"] for c in chain),
                    "confidence": "medium" if weak else "strong", "correlation_type": "same_pid"}
            if weak:
                item["note"] = ("The only corroboration is that the process is not in the baseline, which says "
                                "nothing about its behaviour; confidence lowered to medium.")
            chains.append(item)

        if not chains:
            seen = set()
            for a in sorted(p_pids):
                for b in sorted(s_pids):
                    parent = a if ppid.get(b) == a else b if ppid.get(a) == b else None
                    if not parent or (min(a, b), max(a, b)) in seen:
                        continue
                    seen.add((min(a, b), max(a, b)))
                    child = b if parent == a else a
                    chain = []
                    for f in involved:
                        for pid in (a, b):
                            ev = by_pid.get(f["id"], {}).get(pid)
                            if ev:
                                chain.append(_chain_item(f, ev, process_role="parent" if pid == parent else "child"))
                    chains.append({"correlated_pid": parent, "correlated_findings": chain + host_wide,
                                   "correlated_rule_ids": sorted(ids), "confidence": "medium",
                                   "correlation_type": "parent_child",
                                   "note": f"PID {parent} spawned PID {child}; suspicious activity spans the "
                                           "process boundary."})

        if not chains:
            p_present = any(f["id"] in primary for f in involved)
            s_present = any(f["id"] in secondary for f in involved)
            if p_present and s_present:
                chain = [_chain_item(f, f["evidence"][:5], co_presence=f["id"] in secondary) for f in involved]
                chains.append({"correlated_pid": sorted(p_pids)[0] if p_pids else "host",
                               "correlated_findings": chain, "correlated_rule_ids": sorted(ids),
                               "confidence": "weak", "correlation_type": "co_presence",
                               "note": "Primary and secondary indicators are both present but share no "
                                       "process or parent-child link."})
        kept = []
        for ch in chains:
            for it in ch["correlated_findings"]:
                it["role"] = ("contextual" if it.get("tier") == "context" or it["finding_id"] in IDENTITY_ONLY
                              else "primary" if it["finding_id"] in primary else "secondary")
            ch["confidence"], ch["confidence_rationale"] = assess(ch)
            behaviour = [i for i in ch["correlated_findings"] if i["role"] != "contextual"]
            if ch.get("correlation_type") == "co_presence" and len(behaviour) < 2:
                continue    # one behaviour next to context is not a link between behaviours
            kept.append(ch)
        results.extend(kept)
    return results


# ---------------------------------------------------------------------------
# Relationship types and confidence
# ---------------------------------------------------------------------------

RELATIONSHIPS = {
    "same_pid": ("Direct process relationship", "The findings are about the same process (same PID)."),
    "parent_child": ("Parent-child relationship", "The findings are about a process and the process that started "
                                                  "it, taken from the process tree."),
    "same_file": ("Same-file cross-source relationship", "One file path appears in several independent forensic "
                                                        "records."),
    "co_presence": ("Behavioural co-presence", "The findings are in the same image but share no process, file or "
                                               "time link."),
    "system_wide": ("Cross-layer corroboration", "Independent forensic layers each hold suspicious evidence; they "
                                                 "are not tied to one process."),
}
IDENTITY_ONLY = {"unknown_process_name", "verinfo_mismatch"}
# Rules that read the same process-memory artifacts: together they are one source, not several.
MEMORY_SOURCE = {"injected_code_executing", "malfind_injection", "vad_exec_private", "threads_start_outside_module",
                 "executable_memory_context", "thread_start_unavailable", "memory_network_indicators",
                 "memory_known_bad_indicator"}
_LEVELS = ["weak", "medium", "strong"]


def _source_of(fid: str) -> str:
    return "process memory" if fid in MEMORY_SOURCE else fid


def assess(chain: dict) -> tuple:
    """
    Confidence for one chain, from the relationship type, evidence quality and independence.
    Returns (confidence, [rationale lines]).
    """
    ctype = chain.get("correlation_type", "")
    items = chain.get("correlated_findings", [])
    behaviour = [i for i in items if i.get("role") != "contextual"]
    contextual = [i for i in items if i.get("role") == "contextual"]
    sources = {_source_of(i["finding_id"]) for i in behaviour}
    why = []
    level = {"same_pid": "strong", "parent_child": "medium", "same_file": "medium",
             "co_presence": "weak", "system_wide": "medium"}.get(ctype, "weak")
    why.append(f"Relationship: {RELATIONSHIPS.get(ctype, (ctype,))[0]} (starting level {level}).")

    def down(reason):
        nonlocal level
        new = _LEVELS[max(0, _LEVELS.index(level) - 1)]
        if new != level:
            why.append(f"Lowered to {new}: {reason}")
        level = new

    if ctype in ("same_pid", "parent_child"):
        if len(behaviour) < 2:
            down("only one finding describes behaviour; the rest is identity or context "
                 "(e.g. 'not in the baseline'), which does not corroborate behaviour.")
        elif len(sources) < 2:
            down("all behavioural findings come from the same process-memory artifact, so they are not "
                 "independent corroboration.")
        else:
            why.append(f"{len(sources)} independent sources describe behaviour: {', '.join(sorted(sources))}.")
    elif ctype == "same_file":
        why.append(f"The file appears in {len(items)} record types; this shows the records are consistent, "
                   "not that the file ran or that persistence succeeded.")
    elif ctype == "co_presence":
        why.append("Co-presence on the same host does not raise confidence in an attack sequence.")
    if contextual:
        why.append("Context only (not counted as corroboration): "
                   + ", ".join(sorted({i.get('title', i['finding_id']) for i in contextual})) + ".")
    if any(i.get("tier") == "confirmed" for i in behaviour):
        why.append("At least one member is confirmed attack behaviour on its own.")
    return level, why


_PATH_FIELDS = ("Path", "path", "Decoded", "Data", "ImagePath", "File Path", "FilePath", "MappedPath", "Binary")
_EXEC_PATH = re.compile(r"(?:[a-z]:)?(\\[^\\\"<>|*?\r\n]+)+?\.(?:exe|dll|scr|com|pif|bat|cmd|ps1|vbs|js|hta|sys)\b",
                        re.I)


def _norm_paths(ev: Dict[str, Any]) -> set:
    out = set()
    for k in _PATH_FIELDS:
        v = ev.get(k)
        if not v:
            continue
        t = str(v).replace("\\??\\", "")
        t = re.sub(r"(?i)^\\device\\harddiskvolume\d+", "", t)
        for m in _EXEC_PATH.finditer(t):
            p = re.sub(r"(?i)^[a-z]:", "", m.group(0)).lower()
            if p.count("\\") >= 2:
                out.add(p)
    return out


def same_file(all_findings: List[dict]) -> List[dict]:
    """
    One executable path named by two or more different rules (e.g. a Run key, Shimcache and a
    file object): independent records that point at the same file.
    """
    by_path: Dict[str, Dict[str, list]] = {}
    for f in all_findings:
        if f["id"].startswith("correlation_"):
            continue
        for e in f.get("evidence", []) or []:
            for p in _norm_paths(e):
                by_path.setdefault(p, {}).setdefault(f["id"], []).append(e)
    chains = []
    titles = {f["id"]: f for f in all_findings}
    for path, rules in sorted(by_path.items()):
        if len(rules) < 2 or set(rules) <= {"unknown_process_name", "exec_from_tmp", "verinfo_mismatch"}:
            continue  # several identity views of one running process are one artifact
        chain = [_chain_item(titles[fid], evs[:3]) for fid, evs in rules.items()]
        item = {"correlated_pid": "host", "correlated_findings": chain,
                "correlated_rule_ids": sorted(rules), "confidence": "medium",
                "correlation_type": "same_file", "file": path,
                "note": f"{path} appears in {len(rules)} independent records."}
        for it in chain:
            it["role"] = "contextual" if it.get("tier") == "context" else "secondary"
        item["confidence"], item["confidence_rationale"] = assess(item)
        chains.append(item)
    return chains


def best_confidence(chains: List[dict]) -> str:
    confs = {c.get("confidence", "weak") for c in chains}
    for c in _CONF_ORDER:
        if c in confs:
            return c
    return "weak"


# ---------------------------------------------------------------------------
# Multi-layer correlation and layer coverage
# ---------------------------------------------------------------------------

# An independent forensic layer is a separate source of truth in memory: process objects,
# process memory contents, kernel structures, network objects, registry/system artifacts and
# persistence mechanisms.  Several findings about one memory region are one layer, not many.
LAYERS = {
    "process": {"psxview_hidden", "hollowed_process", "lsass_credential_dump", "handles_lsass_access",
                "amsi_bypass", "etw_patching", "token_impersonation", "exec_from_tmp", "unusual_parent_child",
                "wmi_suspicious_spawn", "lolbin_enhanced", "suspicious_cmdline_args", "verinfo_mismatch",
                "ransomware_indicators", "unknown_process_name", "envars_secrets", "console_command_history",
                "linux_hidden_process", "linux_ldpreload"},
    "memory": {"injected_code_executing", "malfind_injection", "vad_exec_private", "threads_start_outside_module",
               "ldr_unlinked_module", "iat_redirection", "executable_memory_context", "thread_start_unavailable",
               "memory_network_indicators", "memory_known_bad_indicator", "payload_analysis"},
    "kernel": {"ssdt_hooks_suspicious", "kernel_callbacks_suspicious", "kernel_callbacks_unverified",
               "registry_getcellroutine_hooked", "modules_hidden_vs_modscan", "linux_syscall_hooks",
               "linux_unsigned_module"},
    "network": {"suspicious_connection", "suspicious_network_enrichment", "suspicious_port_activity",
                "suspicious_network_malicious_ip", "netscan_beacon_like", "lateral_movement_ports",
                "exfil_connections"},
    "registry": {"filescan_suspicious_names", "strings_sensitive_iocs", "dumpit_present", "archive_staging",
                 "bash_history_suspicious", "userassist_suspicious", "registry_orphan_hives",
                 "shimcache_user_writable"},
    "persistence": {"registry_run_key_persistence", "scheduled_tasks_suspicious", "services_suspicious",
                    "linux_cron_persistence"},
}
LAYER_NAMES = {"process": "Process", "memory": "Process memory", "kernel": "Kernel", "network": "Network",
               "registry": "Registry/system artifacts", "persistence": "Persistence"}
SYSTEM_WIDE_MIN_WEIGHT = 7


def layer_of(fid: str) -> str:
    return next((layer for layer, ids in LAYERS.items() if fid in ids), "")


def layer_coverage(findings: List[dict], rule_status: Dict[str, dict]) -> Dict[str, dict]:
    """
    Per layer: 'suspicious activity observed', 'assessed - nothing found', 'unavailable'
    (every check for it failed or was skipped) or 'not assessed' (no checks for this OS).
    """
    out = {}
    for layer, ids in LAYERS.items():
        st = {fid: rule_status[fid] for fid in ids if fid in rule_status}
        ran = [fid for fid, v in st.items() if v.get("status") == "ran"]
        failed = [fid for fid, v in st.items() if v.get("status") in ("skipped", "error")]
        hits = [f for f in findings if f["id"] in ids and f.get("evidence")]
        strong = [f for f in hits if f.get("tier", "") in ("confirmed", "suspicious")]
        if strong:
            status = "suspicious activity observed"
        elif hits:
            status = "context only"
        elif ran:
            status = "assessed - nothing found"
        elif failed:
            status = "unavailable"
        else:
            status = "not assessed"
        reasons = sorted({rule_status[fid].get("reason", "") for fid in failed} - {""})
        out[layer] = {"name": LAYER_NAMES[layer], "status": status, "checks_ran": len(ran),
                      "checks_unavailable": len(failed), "findings": [f["id"] for f in hits],
                      "unavailable_reason": reasons[0][:300] if reasons and not ran else ""}
    return out


def system_wide(all_findings: List[dict]) -> List[dict]:
    """
    Multi-layer correlation: suspicious-or-stronger findings (weight >= 7) in two or more
    independent layers.  Context findings and correlations do not count.
    """
    hits: Dict[str, List[dict]] = {k: [] for k in LAYERS}
    for f in all_findings:
        if f["id"].startswith("correlation_") or f.get("weight", 0) < SYSTEM_WIDE_MIN_WEIGHT:
            continue
        if f.get("tier") == "context":
            continue
        layer = layer_of(f["id"])
        if layer:
            hits[layer].append(f)
    active = {k: v for k, v in hits.items() if v}
    if len(active) < 2:
        return []
    chain = []
    for layer, fs in active.items():
        for f in sorted(fs, key=lambda x: x.get("weight", 0), reverse=True)[:4]:
            chain.append(_chain_item(f, f.get("evidence", [])[:3], layer=LAYER_NAMES[layer]))
    names = sorted(LAYER_NAMES[k] for k in active)
    for it in chain:
        it["role"] = "secondary"
    return [{"correlated_pid": "system-wide", "correlated_findings": chain,
             "confidence_rationale": [f"Relationship: Cross-layer corroboration across {len(active)} layers.",
                                      "The layers are independent, but no shared process ties them together."],
             "correlated_rule_ids": [c["finding_id"] for c in chain], "confidence": "system_wide",
             "correlation_type": "system_wide", "layers_involved": names,
             "note": f"Suspicious findings in {len(active)} independent layers ({', '.join(names)}). "
                     "This is corroboration across data sources, not proof that the whole system is compromised."}]


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def rule_contribution(finding: dict) -> int:
    """Score contribution of one finding: weight, capped by max_contribution if set."""
    w = int(finding.get("weight", 0))
    cap = finding.get("max_contribution")
    return min(w, int(cap)) if cap is not None else w


def _artifact_keys(f: dict) -> set:
    """The underlying artifacts a finding rests on (memory regions, PIDs for thread rows)."""
    keys = set()
    for e in f.get("evidence", []) or []:
        if e.get("region"):
            keys.add("region:" + str(e["region"]))
    return keys


CORROBORATION_FACTOR = 0.5


def score_findings(findings: List[dict]) -> int:
    """
    Dependency-aware risk score.  Sets ``score_contribution`` and ``score_note`` on every
    finding and returns the total.

    1. Findings are taken strongest first.  A finding resting on memory regions already
       counted by a stronger finding adds only the share of its regions that are new.
    2. A correlation finding adds weight x confidence multiplier x 0.5: its members are
       already scored, so it adds corroboration, not new evidence.
    3. Everything else adds its weight (capped by max_contribution).
    """
    counted: set = set()
    total = 0
    order = sorted(findings, key=lambda f: (f["id"].startswith("correlation_"), -int(f.get("weight", 0))))
    for f in order:
        if f["id"].startswith("correlation_"):
            base = int(f.get("base_weight", f.get("weight", 0)))
            mult = CONFIDENCE_MULTIPLIER.get(f.get("confidence", "weak"), 0.25)
            c = round(base * mult * CORROBORATION_FACTOR)
            note = f"corroboration: {base} x {mult} ({f.get('confidence', 'weak')}) x {CORROBORATION_FACTOR}"
        else:
            w = rule_contribution(f)
            keys = _artifact_keys(f)
            if keys:
                new = keys - counted
                c = round(w * len(new) / len(keys))
                note = ("full weight" if len(new) == len(keys) else
                        f"{len(keys) - len(new)} of {len(keys)} memory regions already counted by a stronger finding")
                counted |= keys
            else:
                c = w
                note = "full weight" if c == int(f.get("weight", 0)) else "capped"
        f["score_contribution"] = c
        f["score_note"] = note
        total += c
    return total


def band_for(score: int, bands: List[dict]) -> str:
    for b in bands or []:
        if score <= int(b["max"]):
            return b["label"]
    return bands[-1]["label"] if bands else "Unknown"
