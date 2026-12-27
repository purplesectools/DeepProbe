"""
Plain-language verdict for people without memory-forensics training.

Every finding gets an evidence tier:
  confirmed   attacker behaviour on its own (strong same-process chains, ransomware
              traces, credential dumping, a known-bad IP from your IOC lists)
  suspicious  worth an analyst's review, may be legitimate
  context     background facts that are not a problem by themselves

The verdict comes from the strongest evidence, not from adding scores up, so a
pile of weak findings can never escalate a host and one decisive finding is
never outvoted.  The numeric score is kept for analysts who want it.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .engines import pid_of

TIER_LABELS = {
    "confirmed": "Confirmed attack behaviour",
    "suspicious": "Suspicious - review",
    "context": "Context only",
}

LEVELS = ["Informational", "Low", "Medium", "High", "Critical"]

DECISIONS = {
    "Critical": "Escalate now: treat the host as compromised, isolate it and engage incident response.",
    "High": "Investigate today: several strong indicators point at the same process.",
    "Medium": "Review: suspicious activity was found that may still be legitimate.",
    "Low": "No action needed: only background observations were found.",
    "Informational": "No findings: nothing suspicious was detected by the checks that ran.",
    "Inconclusive": "Cannot conclude: most checks could not run. Fix the coverage problem and re-run.",
}

# Rules whose hit is attacker behaviour on its own.
CONFIRMED_RULES = {"ransomware_indicators", "lsass_credential_dump", "suspicious_network_malicious_ip",
                   "injected_code_executing", "memory_known_bad_indicator", "skeleton_key_patch"}

# Plain next steps for a non-specialist, by rule; tier defaults below.
NEXT_STEPS = {
    "ransomware_indicators": "Isolate the host now and check whether shared drives and backups are affected.",
    "lsass_credential_dump": "Assume credentials on this host are stolen: reset passwords for accounts that logged on here.",
    "suspicious_network_malicious_ip": "Block the IP and search your proxy/firewall logs for other hosts talking to it.",
    "exec_from_tmp": "Find the file at the listed path, hash it and check the hash in your threat-intel tool.",
    "injected_code_executing": "Treat the listed processes as running malware: isolate the host, then scan the extracted payload (artifacts/payloads) and look up its SHA-256.",
    "malfind_injection": "Ask an analyst to scan the extracted region (artifacts/payloads); packers, JIT and security tools can cause this.",
    "threads_start_outside_module": "Ask an analyst to check what code runs at the listed address; JIT engines can cause this.",
    "executable_memory_context": "No action needed: these regions hold no code.",
    "thread_start_unavailable": "No action needed: the start address was not recorded, so there is nothing to check.",
    "kernel_callbacks_unverified": "No action on its own; a specialist can check it if other kernel findings appear.",
    "memory_known_bad_indicator": "Block the listed addresses and search firewall/proxy logs for any host that contacted them.",
    "memory_network_indicators": "Search firewall/proxy logs for these addresses; start with those inside the flagged region.",
    "shimcache_user_writable": "Find the file at the listed path, hash it and check the hash in your threat-intel tool.",
    "psxview_hidden": "A hidden process is rare in normal use: escalate to an analyst.",
    "hollowed_process": "Escalate: a legitimate-looking process may be running different code.",
    "ldr_unlinked_module": "Ask an analyst to check the DLL at the listed path.",
    "handles_lsass_access": "Check whether the listed program is a security product; if not, treat as credential theft.",
    "token_impersonation": "Check whether the listed program is an admin or security tool; if not, escalate.",
    "suspicious_port_activity": "Search firewall logs for this port from other hosts; block it if it is not used by your business.",
    "suspicious_connection": "Look up the remote IPs in your threat-intel tool.",
    "lateral_movement_ports": "Check whether the remote host was accessed from this machine; look for the same activity on it.",
    "exfil_connections": "Check proxy/firewall logs for how much data went to the listed IPs.",
    "netscan_beacon_like": "Script hosts rarely talk to the internet: check the remote IP and the process's command line.",
    "registry_run_key_persistence": "Check the listed Run entry; remove it only after the investigation preserves evidence.",
    "services_suspicious": "Check who installed the listed service and whether its file is signed.",
    "scheduled_tasks_suspicious": "Check who created the listed task and what it runs.",
    "suspicious_cmdline_args": "Read the full command line; encoded PowerShell is a common attack pattern.",
    "lolbin_enhanced": "Read the full command line: built-in Windows tools used to download or run code are a common attack pattern.",
    "amsi_bypass": "Escalate: disabling Windows' script scanning is typical of malware.",
    "etw_patching": "Escalate: disabling Windows event logging is typical of attackers covering tracks.",
    "wmi_suspicious_spawn": "Check whether WMI is used by your admin tools; otherwise this suggests remote execution.",
    "verinfo_mismatch": "A Windows program name running from the wrong folder is a disguise: hash and check the file.",
    "envars_secrets": "A secret was stored in an environment variable: note it, it may unlock other evidence.",
    "archive_staging": "Check what the archive contains and when it was created.",
    "kernel_callbacks_suspicious": "Ask a specialist: kernel-level hooks can indicate a rootkit but need expert review.",
    "ssdt_hooks_suspicious": "Ask a specialist: kernel-level hooks can indicate a rootkit but need expert review.",
    "modules_hidden_vs_modscan": "Ask a specialist to check the listed driver.",
    "dumpit_present": "Expected if this tool captured the image; otherwise ask who ran it.",
    "remote_access_tools": "Ask IT whether this remote access tool is approved here; if not, block it and check its connection logs.",
    "tunneling_tools": "Find where the tunnel goes (command line) and block it; check which internal hosts were reached through it.",
    "cryptominer_activity": "Stop the miner and find how it got in: miners usually come with a wider compromise.",
    "domain_discovery": "Check who ran these commands; if it was not an administrator, look for lateral movement from this host.",
    "credential_theft_tools": "Assume the listed credentials are stolen: reset them (for DCSync or NTDS, the whole domain including krbtgt twice).",
    "defense_impairment": "Re-enable the protection, then check what ran after it was turned off.",
    "service_stop_impact": "Isolate the host now: stopping backups and databases usually happens minutes before encryption.",
    "lateral_movement_tools": "List the remote hosts in the command lines and check each of them for the same activity.",
    "exfiltration_tools": "Check proxy/firewall logs for how much data left and where it went; preserve the tool's config file.",
    "persistence_commands": "Find the autostart entry the command created and record it before removing it.",
    "reverse_shell_command": "Escalate: block the remote address in the command line and isolate the host.",
    "webshell_activity": "Find the web shell file in the web root (newest .aspx/.jsp/.php files) and check web server logs for the requests.",
    "uac_bypass": "Escalate: something gained administrator rights without a prompt; check the child process.",
    "service_spawned_shell": "Check the service's logs for the request that started the shell; patch the service.",
    "process_ghosting": "Escalate: dump the process (it has no file on disk) and analyse it.",
    "skeleton_key_patch": "Escalate immediately: reboot the domain controller after preserving evidence, and reset all privileged passwords.",
    "vulnerable_driver_loaded": "Check whether a hardware utility needs this driver; if not, treat it as an attempt to disable security tools.",
    "direct_syscalls": "Ask an analyst to examine the listed process; extract its memory and scan it.",
    "shell_with_network": "Look up the remote address and isolate the host if it is not one of yours.",
    "yara_memory_match": "Check what the matched rule describes; for a malware-family rule, treat the process as infected.",
    "unix_code_injection": "Ask an analyst to check the region; ignore it for known JIT programs.",
    "linux_kernel_hooks": "Escalate to a specialist: kernel hooks mean a rootkit; do not trust tools running on this host.",
    "linux_keyboard_notifier": "Escalate: keystrokes on this host, including passwords, may have been captured.",
    "linux_shared_creds": "Escalate: a rootkit gave this process root; do not trust tools running on this host.",
    "linux_fileless_exec": "Dump the process memory: the program exists nowhere else.",
    "mac_kernel_hooks": "Escalate to a specialist: kernel hooks mean a rootkit.",
}
# Legitimate explanations an analyst should rule out, by rule.
ALTERNATIVES = {
    "injected_code_executing": "Software protectors/packers and some security products unpack code into private "
                               "memory; check whether the process is such a product before concluding.",
    "malfind_injection": "JIT engines (browsers, .NET, Java), packers and security tools create executable "
                         "private memory.",
    "threads_start_outside_module": "JIT-compiled code and some packers start threads outside files.",
    "vad_exec_private": "JIT engines and the WoW64 layer create writable+executable memory.",
    "kernel_callbacks_suspicious": "Drivers unloaded without clean-up, or drivers missing from the module list "
                                   "because of a smear in the capture.",
    "kernel_callbacks_unverified": "Freed pool memory, capture smear, or a driver missing from the module list.",
    "unknown_process_name": "Any software your baseline does not list.",
    "registry_run_key_persistence": "Legitimate software installed per-user (updaters, sync clients) autostarts "
                                    "from user folders too.",
    "shimcache_user_writable": "Installers and portable tools run from user folders.",
    "userassist_suspicious": "Administrators and users open command prompts for normal work.",
    "memory_network_indicators": "Cached web pages, configuration of legitimate software and old connections "
                                 "leave addresses in memory.",
    "correlation_same_file": "A legitimate per-user program also appears in autostart, Shimcache and the file list.",
    "remote_access_tools": "Approved IT support or remote-work software.",
    "tunneling_tools": "Developers and administrators use ngrok, ssh forwarding or cloudflared for legitimate access.",
    "domain_discovery": "Administrators and IT scripts run these commands for normal work.",
    "credential_theft_tools": "An authorised penetration test or red-team exercise.",
    "defense_impairment": "IT troubleshooting, or software installers that add Defender exclusions.",
    "service_stop_impact": "Planned maintenance or a backup job stopping its own services.",
    "exfiltration_tools": "Approved backup or file-sync jobs.",
    "lateral_movement_tools": "Administrators use PsExec and PowerShell remoting for normal work.",
    "persistence_commands": "Software installers and IT deployment scripts create autostart entries.",
    "vulnerable_driver_loaded": "Hardware monitoring, overclocking or vendor update tools ship some of these drivers.",
    "direct_syscalls": "Some security products, anti-cheat engines and games make direct system calls.",
    "shell_with_network": "Administrators' PowerShell scripts downloading updates or calling APIs.",
    "yara_memory_match": "Generic or hunting rules can match legitimate software; check the rule's description.",
    "unix_code_injection": "JIT engines (Java, Node.js, browsers) and some interpreters create such memory.",
    "linux_keyboard_notifier": "Accessibility, input-method or remote-console modules.",
    "uac_bypass": "Rare; some administrative scripts launch from these programs.",
}
TIER_NEXT_STEP = {
    "confirmed": "Escalate to incident response with this report.",
    "suspicious": "Have an analyst review the listed processes and files.",
    "context": "No action needed on its own; use it as context for other findings.",
}


def tier_of(finding: Dict[str, Any]) -> str:
    fid = finding["id"]
    if finding.get("tier") in TIER_LABELS:
        return finding["tier"]
    if fid.startswith("correlation_"):
        return {"strong": "confirmed", "medium": "suspicious", "system_wide": "suspicious"}.get(
            finding.get("confidence", "weak"), "context")
    if fid == "suspicious_network_malicious_ip":
        # Confirmed only when a source rates an address Malicious; a Suspicious reputation
        # (attacker lists, crowd reports) is something to review, not proof.
        rated = [str(e.get("reputation", "")) for e in finding.get("evidence", []) or [] if isinstance(e, dict)]
        return "confirmed" if (not rated or "Malicious" in rated) else "suspicious"
    if fid in CONFIRMED_RULES:
        return "confirmed"
    return "suspicious" if int(finding.get("weight", 0)) >= 5 else "context"


def _who(finding: Dict[str, Any]) -> str:
    """Short 'process (PID)' description of what a finding is about."""
    items = []
    if "correlated_chains" in finding:
        for ch in finding["correlated_chains"]:
            pid = str(ch.get("correlated_pid", ""))
            name = ""
            for cf in ch.get("correlated_findings", []):
                for ev in cf.get("evidence", []):
                    if pid_of(ev) == pid:
                        name = ev.get("name") or ev.get("process") or ev.get("owner") or ""
                        break
                if name:
                    break
            if pid and pid not in ("host", "system-wide"):
                items.append(f"{name} (PID {pid})" if name else f"PID {pid}")
    else:
        for ev in finding.get("evidence", []):
            pid = pid_of(ev)
            name = ev.get("name") or ev.get("process") or ev.get("owner") or ""
            if pid:
                items.append(f"{name} (PID {pid})" if name and not name.startswith("(") else f"PID {pid}")
            elif ev.get("Path"):
                items.append(str(ev["Path"]).split("\\")[-1])
            elif ev.get("ip") or ev.get("ForeignAddr"):
                items.append(str(ev.get("ip") or ev.get("ForeignAddr")))
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return ", ".join(out[:4]) + (f" and {len(out) - 4} more" if len(out) > 4 else "")


def _pids(finding: Dict[str, Any]) -> set:
    if "correlated_chains" in finding:
        return {str(c.get("correlated_pid")) for c in finding["correlated_chains"]} - {"host", "system-wide"}
    return {pid_of(e) for e in finding.get("evidence", [])} - {""}


def annotate(findings: List[Dict[str, Any]]) -> None:
    """Add tier, tier_label, who and next_step to every finding (in place)."""
    for f in findings:
        f["tier"] = tier_of(f)
        f["tier_label"] = TIER_LABELS[f["tier"]]
        f["who"] = _who(f)
        f["next_step"] = NEXT_STEPS.get(f["id"], TIER_NEXT_STEP[f["tier"]])
        if f["id"] in ALTERNATIVES:
            f["alternatives"] = ALTERNATIVES[f["id"]]


def decide(findings: List[Dict[str, Any]], coverage_ratio: float) -> Dict[str, Any]:
    """Verdict level, decision sentence and the findings that drove it."""
    annotate(findings)
    order = {"confirmed": 0, "suspicious": 1, "context": 2}
    impact = ("ransomware", "lsass", "credential", "malicious_ip", "injected")   # what a responder must hear first
    ranked = sorted(findings, key=lambda f: (order[f["tier"]], not any(k in f["id"] for k in impact),
                                             -int(f.get("weight", 0))))
    confirmed = [f for f in ranked if f["tier"] == "confirmed"]
    suspicious = [f for f in ranked if f["tier"] == "suspicious"]
    context = [f for f in ranked if f["tier"] == "context"]

    # High: two or more strong (weight >= 10) suspicious rules about the same process.
    strong = [f for f in suspicious if int(f.get("weight", 0)) >= 10 and not f["id"].startswith("correlation_")]
    linked = any(_pids(a) & _pids(b) for i, a in enumerate(strong) for b in strong[i + 1:])

    if confirmed:
        level = "Critical"
    elif linked:
        level = "High"
    elif suspicious:
        level = "Medium"
    elif context:
        level = "Low"
    else:
        level = "Informational"
    if coverage_ratio < 0.5 and level in ("Informational", "Low"):
        level = "Inconclusive"

    drivers = ((confirmed + suspicious) or context)[:3]
    return {
        "level": level,
        "decision": DECISIONS[level],
        "drivers": [{"id": f["id"], "title": f.get("title", f["id"]), "tier": f["tier"], "who": f["who"],
                     "next_step": f["next_step"]} for f in drivers],
        "counts": {"confirmed": len(confirmed), "suspicious": len(suspicious), "context": len(context)},
    }
