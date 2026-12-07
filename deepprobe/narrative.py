"""
Evidence-backed explanations for correlation findings.

A correlation narrative may only mention behaviour that one of its member findings
actually observed.  Each member contributes one "observed" sentence built from its own
evidence; the interpretation sentence is chosen from the set of member rules present, so
a technique (for example IAT redirection) can never appear unless its rule fired.
"""

from __future__ import annotations

from typing import Any, Dict, List

# Observed behaviour per rule, in plain language.  {n} = evidence items in this chain.
OBSERVED = {
    "injected_code_executing": "a program image in private memory with no file behind it, with threads running from it",
    "malfind_injection": "private executable memory containing code or a PE header",
    "vad_exec_private": "private writable+executable memory",
    "threads_start_outside_module": "threads starting in executable memory with no file behind it",
    "iat_redirection": "import address table entries pointing outside their modules",
    "unknown_process_name": "a process name that is not in the baseline (identity only, not behaviour)",
    "exec_from_tmp": "a program running from a temporary or user-writable folder",
    "suspicious_cmdline_args": "a suspicious command line",
    "verinfo_mismatch": "a process whose name and location do not match",
    "psxview_hidden": "a process hidden from at least one process list",
    "ldr_unlinked_module": "a module mapped but missing from the loader lists",
    "handles_lsass_access": "a handle to lsass.exe with memory-read rights",
    "lsass_credential_dump": "traces of an LSASS memory dump",
    "token_impersonation": "powerful privileges enabled on the process token",
    "amsi_bypass": "signs of the Windows script-scanning interface being disabled",
    "etw_patching": "signs of Windows event tracing being patched",
    "suspicious_connection": "a network connection to an external address",
    "suspicious_network_enrichment": "a connection to an address flagged by enrichment",
    "suspicious_port_activity": "use of a port associated with attack tooling",
    "netscan_beacon_like": "a script host or unusual process talking to the internet",
    "exfil_connections": "many connections to external addresses",
    "registry_run_key_persistence": "a Run-key autostart entry",
    "scheduled_tasks_suspicious": "a suspicious scheduled task",
    "services_suspicious": "a suspicious service",
    "filescan_suspicious_names": "files with suspicious names in memory",
    "unusual_parent_child": "an unusual parent-child process relationship",
    "archive_staging": "archive files that may hold staged data",
    "ssdt_hooks_suspicious": "a system-call table entry outside the kernel",
    "kernel_callbacks_suspicious": "a live kernel callback outside every known driver",
    "registry_getcellroutine_hooked": "a hooked registry cell routine",
    "modules_hidden_vs_modscan": "a driver found by scanning but missing from the loaded list",
    "registry_orphan_hives": "registry hives missing from the hive list",
    "entropy_anomaly": "high-entropy (packed or encrypted) memory",
    "wmi_suspicious_spawn": "a process started through WMI",
    "lolbin_enhanced": "a built-in Windows tool used to download or run code",
}

# Interpretations: (required rule-id groups, sentence).  Every group must have at least one
# member present for the sentence to be used.
_INJECTION = {"injected_code_executing", "malfind_injection", "vad_exec_private", "threads_start_outside_module"}
_NETWORK = {"suspicious_connection", "suspicious_network_enrichment", "suspicious_port_activity",
            "netscan_beacon_like", "exfil_connections"}
_PERSIST = {"registry_run_key_persistence", "scheduled_tasks_suspicious", "services_suspicious"}
_CRED = {"handles_lsass_access", "lsass_credential_dump"}
_KERNEL = {"ssdt_hooks_suspicious", "kernel_callbacks_suspicious", "registry_getcellroutine_hooked",
           "modules_hidden_vs_modscan"}
INTERPRETATIONS = [
    ([_INJECTION, _CRED], "Code running from injected memory in a process that also touches LSASS is consistent "
                          "with credential theft."),
    ([_INJECTION, _NETWORK], "Injected code in a process that also has suspicious network activity is consistent "
                             "with remote control of that process."),
    ([_PERSIST, {"exec_from_tmp", "unknown_process_name", "suspicious_cmdline_args", "unusual_parent_child",
                 "filescan_suspicious_names"}],
     "An autostart mechanism next to unusual execution is consistent with an attacker keeping a foothold."),
    ([_KERNEL, {"psxview_hidden", "ldr_unlinked_module", "registry_orphan_hives"}],
     "Kernel-level changes alongside hidden objects are consistent with a rootkit."),
    ([{"injected_code_executing"}], "Code is executing from memory that has no file on disk, which is how "
                                    "injected or reflectively loaded malware runs."),
    ([_INJECTION], "Executable memory without a file behind it can hold injected code; it can also come from "
                   "packers or JIT engines, so it needs review."),
]


def _evidence_ref(item: Dict[str, Any]) -> str:
    """Short reference to the concrete artifact(s) behind one chain member."""
    refs = []
    for e in item.get("evidence", [])[:3]:
        if e.get("Start"):
            refs.append(f"region {e['Start']}" + (f" ({e.get('Protection')})" if e.get("Protection") else ""))
        elif e.get("TID"):
            refs.append(f"TID {e['TID']} @ {e.get('Address', '?')}")
        elif e.get("Decoded"):
            refs.append(f"{e.get('Name', '')} -> {str(e['Decoded'])[:80]}")
        elif e.get("path") or e.get("Path"):
            refs.append(str(e.get("path") or e.get("Path"))[:80])
        elif e.get("ForeignAddr") or e.get("ip"):
            refs.append(str(e.get("ForeignAddr") or e.get("ip")))
    return ", ".join(dict.fromkeys(refs))


# What a claim needs before it may be made.  Used by the explanation ("what cannot be concluded")
# and by the Ask AI guard (deepprobe/ai_guard.py), so both apply the same rules.
CLAIM_SUPPORT = {
    "lateral movement": {"lateral_movement_ports", "correlation_lateral_movement"},
    "credential theft or creation": {"lsass_credential_dump", "handles_lsass_access", "envars_secrets"},
    "privilege escalation": {"token_impersonation"},
    "data exfiltration": {"exfil_connections", "correlation_exfil_chain"},
    "network communication by a process": {"suspicious_connection", "suspicious_network_enrichment",
                                           "suspicious_network_malicious_ip", "netscan_beacon_like",
                                           "suspicious_port_activity", "lateral_movement_ports", "exfil_connections"},
    "rootkit": {"ssdt_hooks_suspicious", "kernel_callbacks_suspicious", "modules_hidden_vs_modscan",
                "registry_getcellroutine_hooked"},
    "ransomware or encryption": {"ransomware_indicators"},
}

_ALTERNATIVES_BY_TYPE = {
    "same_file": "A legitimate per-user program (updater, sync client) also appears in a Run key, Shimcache and "
                 "the file list.",
    "co_presence": "Unrelated events on the same host: normal user activity next to an unrelated finding.",
    "same_pid": "Packers, software protectors, JIT engines or security products can produce several of these "
                "signs in one legitimate process.",
    "parent_child": "A legitimate program starting a helper process.",
    "system_wide": "Several independent false positives on one host.",
}

_VALIDATION_BY_TYPE = {
    "same_file": ["Hash the file at the listed path (from disk or a forensic image) and look the hash up.",
                  "Check whether a process with that path was running or ran (process list, Prefetch, EDR logs)."],
    "same_pid": ["Scan the extracted region (artifacts/payloads) with YARA or an AV engine and look up its hash.",
                 "Check the process's network activity in firewall/proxy/EDR logs for the capture time."],
    "parent_child": ["Confirm the parent-child link and command lines in EDR or Sysmon logs."],
    "co_presence": ["Look for a shared process, file or time link before treating these as one incident."],
    "system_wide": ["Review each layer's finding on its own; confirm at least one with an external source."],
}


def _ref_list(items: List[Dict[str, Any]]) -> List[str]:
    out = []
    for it in items:
        ref = _evidence_ref(it)
        out.append(f"{it.get('title', it['finding_id'])}" + (f" ({ref})" if ref else ""))
    return list(dict.fromkeys(out))


def explain(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Structured, evidence-backed explanation of a correlation finding:
    relationship type, primary / secondary / contextual evidence, what is observed, what may be
    inferred, what cannot be concluded, alternative explanations, confidence and why, validation
    steps and the ATT&CK techniques the behavioural members support.
    """
    from .correlation import RELATIONSHIPS
    from . import attack_ids
    observed: List[str] = []
    basis: List[Dict[str, Any]] = []
    present: set = set()
    roles: Dict[str, List[Dict[str, Any]]] = {"primary": [], "secondary": [], "contextual": []}
    rationale: List[str] = []
    for ch in finding.get("correlated_chains", []):
        pid = ch.get("correlated_pid")
        proc = ""
        for item in ch.get("correlated_findings", []):
            for e in item.get("evidence", []):
                if str(e.get("pid", "")) == str(pid):
                    proc = proc or e.get("process") or e.get("name") or ""
        where = (f"{proc} (PID {pid})" if proc else f"PID {pid}") if pid not in ("host", "system-wide") else \
            "On this host"
        parts = []
        for item in ch.get("correlated_findings", []):
            fid = item["finding_id"]
            present.add(fid)
            roles.setdefault(item.get("role", "secondary"), []).append(item)
            phrase = OBSERVED.get(fid, item.get("title", fid).lower())
            ref = _evidence_ref(item)
            layer = f"[{item['layer']}] " if item.get("layer") else ""
            parts.append(f"{layer}{phrase}" + (f" ({ref})" if ref else ""))
            basis.append({"finding_id": fid, "pid": pid, "role": item.get("role", ""), "evidence_ref": ref,
                          "evidence_items": len(item.get("evidence", []))})
        if parts:
            observed.append(f"{where}: " + "; ".join(parts))
        rationale += [r for r in ch.get("confidence_rationale", []) if r not in rationale]

    ctypes = [ch.get("correlation_type", "") for ch in finding.get("correlated_chains", [])]
    ctype = "system_wide" if finding["id"] == "correlation_system_wide" else (ctypes[0] if ctypes else "")
    conf = finding.get("confidence", "")
    rel_label, rel_meaning = RELATIONSHIPS.get(ctype, (ctype or "Unknown", ""))

    if ctype == "system_wide":
        layers = sorted({i.get("layer") for ch in finding.get("correlated_chains", [])
                         for i in ch.get("correlated_findings", []) if i.get("layer")})
        inferred = (f"Suspicious findings come from {len(layers)} independent data sources ({', '.join(layers)}). "
                    "That makes coincidence less likely, but does not by itself show what the attacker did.")
    elif conf == "weak" or ctype == "co_presence":
        inferred = ("These indicators are only present in the same image and share no process; they may be "
                    "unrelated, so no attack sequence is inferred.")
    elif ctype == "same_file":
        inferred = ("The same file appears in several independent records. That ties the records together; whether "
                    "the file is malicious, whether it ran, and whether the autostart entry ever fired still have "
                    "to be checked.")
    else:
        inferred = next((sentence for groups, sentence in INTERPRETATIONS if all(present & g for g in groups)), "")

    behavioural = {i["finding_id"] for r in ("primary", "secondary") for i in roles.get(r, [])}
    cannot = [f"{claim.capitalize()}: no finding in this group shows it."
              for claim, needs in CLAIM_SUPPORT.items() if not (behavioural & needs)]
    if ctype == "same_file":
        cannot = ["That the file executed: Shimcache and file objects show presence, a Run key shows configuration.",
                  "That persistence succeeded: a Run key is configuration; it does not show the entry ever ran.",
                  "That there are several entry points or attack vectors: these are records of one file."] + cannot
    if ctype in ("co_presence", "system_wide"):
        cannot.insert(0, "That these findings are steps of one attack sequence or in what order they happened.")
    if behavioural & {"injected_code_executing", "malfind_injection", "threads_start_outside_module"}:
        cannot.insert(0, "Which injection technique was used: the evidence shows code running from memory without "
                         "a file, not how it got there.")
    if behavioural & {"memory_network_indicators", "memory_known_bad_indicator"} and \
            not behavioural & CLAIM_SUPPORT["network communication by a process"]:
        cannot.insert(0, "That the process communicated with the listed addresses: they are strings in memory, "
                         "not observed connections.")

    from .verdict import ALTERNATIVES, NEXT_STEPS
    alternatives = [_ALTERNATIVES_BY_TYPE[ctype]] if ctype in _ALTERNATIVES_BY_TYPE else []
    alternatives += [ALTERNATIVES[f] for f in sorted(present) if f in ALTERNATIVES]
    validation = list(_VALIDATION_BY_TYPE.get(ctype, []))
    validation += [NEXT_STEPS[f] for f in sorted(behavioural) if f in NEXT_STEPS]

    # ATT&CK: only techniques of behavioural members, with canonical names
    attack = []
    for item in roles.get("primary", []) + roles.get("secondary", []):
        for t in item.get("mitre", []) or []:
            if attack_ids.name(t) and t not in [a["id"] for a in attack] and not str(t).startswith("TA"):
                attack.append({"id": t, "name": attack_ids.name(t), "basis": item.get("title", item["finding_id"])})
    if not attack:
        valid, _ = attack_ids.validate(finding.get("mitre", []))
        attack = [{"id": t, "name": attack_ids.name(t), "basis": "member findings"}
                  for t in valid if not t.startswith("TA")]

    return {"relationship": {"type": ctype, "label": rel_label, "meaning": rel_meaning},
            "primary": _ref_list(roles.get("primary", [])), "secondary": _ref_list(roles.get("secondary", [])),
            "contextual": _ref_list(roles.get("contextual", [])),
            "observed": list(dict.fromkeys(observed)), "inferred": inferred,
            "cannot_conclude": list(dict.fromkeys(cannot)), "alternatives": list(dict.fromkeys(alternatives)),
            "confidence": conf, "confidence_rationale": rationale,
            "confidence_note": rationale[-1] if rationale else "",
            "validation_steps": list(dict.fromkeys(validation))[:5], "attack": attack, "basis": basis}


def narrative_text(finding: Dict[str, Any]) -> str:
    n = finding.get("explanation") or explain(finding)
    parts = [f"{n['relationship']['label']}."] if n.get("relationship", {}).get("label") else []
    if n["observed"]:
        parts.append("Observed: " + "; ".join(n["observed"]) + ".")
    if n.get("inferred"):
        parts.append("Interpretation: " + n["inferred"])
    if n.get("confidence"):
        parts.append(f"Confidence {n['confidence']}: " + " ".join(n.get("confidence_rationale", [])[1:3]))
    return " ".join(parts)
