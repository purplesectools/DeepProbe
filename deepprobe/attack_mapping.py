"""
Evidence-to-technique mapping with provenance.

Every ATT&CK technique attached to a finding gets a mapping record:
    technique, name, level (technique / sub-technique), tactics, basis (observed / inferred),
    rationale, confidence (high / medium / low), finding_id, evidence_ids, needed_to_confirm

"observed" means the evidence itself shows the behaviour the technique describes; "inferred" means
the evidence is consistent with it but does not show it.  Techniques without a rationale here are
kept only as "inferred" with a generic rationale, so nothing appears without saying why.
"""

from __future__ import annotations

from typing import Any, Dict, List

from . import attack_ids

# rule -> technique -> (basis, rationale, what would confirm an inferred mapping)
RATIONALE: Dict[str, Dict[str, tuple]] = {
    "injected_code_executing": {"T1055": ("observed", "Threads run from a program image in private memory with no file "
                                          "behind it: code was placed into this process. Which injection method "
                                          "(sub-technique) was used is not determined.", "")},
    "malfind_injection": {"T1055": ("inferred", "Private executable memory holds code, which injection produces, but "
                                    "no thread was seen running from it.", "A thread starting in the region, or the "
                                    "region's code matching known malware.")},
    "vad_exec_private": {"T1055": ("inferred", "Writable+executable private memory is where injected code is staged; "
                                   "its content was not inspected.", "Code in the region and a thread running from it.")},
    "threads_start_outside_module": {"T1055": ("inferred", "A thread starts in memory with no file behind it.",
                                               "The region holding injected code (PE header or known malware).")},
    "handles_dangerous_access": {"T1055": ("inferred", "A handle grants rights to write to or create threads in "
                                           "another process.", "Injected memory in the target process.")},
    "ldr_unlinked_module": {"T1055": ("inferred", "A module is mapped but hidden from the loader lists.",
                                      "The module's code being malicious.")},
    "hollowed_process": {"T1055.012": ("observed", "The process image in memory does not match its file "
                                       "(Volatility hollowprocesses).", "")},
    "registry_run_key_persistence": {"T1547.001": ("observed", "A Run/RunOnce value starts a program from a risky "
                                                   "location. This is the persistence configuration; it does not show "
                                                   "the entry ever ran.", "")},
    "lsass_credential_dump": {"T1003.001": ("observed", "A command line or file shows an LSASS memory dump.", "")},
    "handles_lsass_access": {"T1003.001": ("inferred", "A process holds a handle to lsass.exe that allows reading its "
                                           "memory.", "A dump file, or the process's code reading LSASS memory.")},
    "psxview_hidden": {"T1014": ("inferred", "A process is missing from some process lists.",
                                 "A hooked kernel structure or a hidden driver.")},
    "ssdt_hooks_suspicious": {"T1014": ("inferred", "A system-call table entry points outside the kernel.",
                                        "The owning driver being malicious.")},
    "kernel_callbacks_suspicious": {"T1014": ("inferred", "A live kernel callback points outside every known driver.",
                                              "The code at that address being malicious.")},
    "registry_getcellroutine_hooked": {"T1014": ("inferred", "A registry cell routine is hooked.",
                                                 "The hooking driver being malicious.")},
    "modules_hidden_vs_modscan": {"T1014": ("inferred", "A driver is found by scanning but missing from the list.",
                                            "The driver being malicious rather than unloaded.")},
    "suspicious_network_malicious_ip": {"T1071": ("inferred", "A recovered connection goes to a known-bad address; the "
                                                  "application protocol is not observed.", "Proxy/firewall logs showing "
                                                  "the protocol used.")},
    "netscan_beacon_like": {"T1071": ("inferred", "A script host or unusual process has an outbound connection.",
                                      "Repeated connections over time in network logs.")},
    "suspicious_cmdline_args": {"T1059": ("observed", "The command line of an interpreter shows the command that ran.",
                                          "")},
    "unusual_parent_child": {"T1059": ("inferred", "A command interpreter was started by an unusual parent.",
                                       "The commands it ran.")},
    "console_command_history": {"T1059.003": ("observed", "Commands typed into cmd.exe are recovered from memory.", "")},
    "services_suspicious": {"T1543.003": ("observed", "A service is configured to run a program from a risky path.",
                                          "")},
    "scheduled_tasks_suspicious": {"T1053.005": ("observed", "A scheduled task is configured to run a suspicious "
                                                 "command.", "")},
    "lolbin_enhanced": {"T1218": ("observed", "A built-in Windows binary was run with arguments that load or download "
                                  "code.", "")},
    "wmi_suspicious_spawn": {"T1047": ("observed", "A process was started by the WMI provider host.", "")},
    "token_impersonation": {"T1134": ("inferred", "Powerful token privileges are enabled.",
                                      "A token being duplicated or used by another process.")},
    "amsi_bypass": {"T1685": ("observed", "The script-scanning interface is patched in memory.", "")},
    "etw_patching": {"T1685": ("observed", "Event tracing is patched in memory.", "")},
    "ransomware_indicators": {"T1486": ("observed", "Ransom notes, encrypted-file extensions or a decryptor are "
                                        "present.", ""),
                              "T1490": ("inferred", "Shadow-copy deletion commands are associated with this activity.",
                                        "The deletion command line itself.")},
    "verinfo_mismatch": {"T1036": ("inferred", "A Windows program name runs from an unexpected folder.",
                                   "The file's hash differing from the genuine program.")},
    "lateral_movement_ports": {"T1021": ("inferred", "An unexpected process connects to a remote-administration port.",
                                         "Logon or execution on the remote host.")},
    "archive_staging": {"T1560.001": ("inferred", "Archives sit in user folders.", "What the archives contain."),
                        "T1074.001": ("inferred", "Archives sit in user folders.", "What the archives contain.")},
    "exfil_connections": {"T1041": ("inferred", "Many outbound connections to external addresses.",
                                    "Data volumes in proxy/firewall logs.")},
    "envars_secrets": {"T1552": ("observed", "A secret is stored in an environment variable.", "")},
    "strings_sensitive_iocs": {"T1552": ("inferred", "Credential-like strings were found in memory.",
                                         "Where the strings came from.")},
}

_CONF = {("observed", "confirmed"): "high", ("observed", "suspicious"): "medium", ("observed", "context"): "low",
         ("inferred", "confirmed"): "medium", ("inferred", "suspicious"): "low", ("inferred", "context"): "low"}


def _obs(why, confirm=""):
    return ("observed", why, confirm or "The full command line, the parent process and the file on disk.")


_PATTERN = ("A running process, or a command line still in memory, matched a known tool or command for this "
            "technique (see the evidence's 'indicator'). Only techniques whose patterns matched are mapped.")

for _rid, _techs in {
    "remote_access_tools": ["T1219.002"], "tunneling_tools": ["T1572", "T1090", "T1090.003"],
    "cryptominer_activity": ["T1496.001"],
    "domain_discovery": ["T1087.002", "T1069.002", "T1482", "T1046", "T1033"],
    "credential_theft_tools": ["T1558.003", "T1003.006", "T1003.002", "T1003.003", "T1555", "T1555.003",
                               "T1056.002", "T1555.001", "T1003.008"],
    "lateral_movement_tools": ["T1569.002", "T1021.002", "T1021.006", "T1021.001", "T1053.005"],
    "defense_impairment": ["T1685", "T1686", "T1688", "T1222.001", "T1564.001"], "service_stop_impact": ["T1489"],
    "exfiltration_tools": ["T1567.002", "T1567", "T1048", "T1041"],
    "persistence_commands": ["T1547.001", "T1546.012", "T1547.004", "T1546.003", "T1543.003", "T1053.005",
                             "T1546.010", "T1053.003", "T1543.001", "T1543.002", "T1037.004", "T1574.006"],
    "reverse_shell_command": ["T1059", "T1059.004", "T1059.001"],
}.items():
    RATIONALE.setdefault(_rid, {}).update({t: _obs(_PATTERN) for t in _techs})

_LOLBIN_WHY = ("A command line of a built-in Windows program used to download, decode or run code was in memory; the "
               "technique follows from which program and arguments matched (see 'lolbin').")
RATIONALE.setdefault("lolbin_enhanced", {}).update(
    {t: _obs(_LOLBIN_WHY) for t in ["T1105", "T1218.005", "T1218.011", "T1047", "T1218.007", "T1218.010",
                                    "T1218.003", "T1218.008", "T1218.009", "T1197", "T1027.010"]})
RATIONALE.setdefault("etw_patching", {}).update({
    "T1685.001": _obs("A command that disables an event log or audit policy was in memory."),
    "T1685.005": _obs("A command that clears Windows event logs was in memory.")})
RATIONALE.setdefault("linux_unsigned_module", {}).setdefault(
    "T1014", ("observed", "A kernel module is hidden from the module list or loaded unsigned and out of tree.",
              "The module's code and what it hooks."))
RATIONALE["linux_unsigned_module"].setdefault(
    "T1547.006", ("inferred", "A hidden or unsigned kernel module is loaded; modules load at boot only if configured "
                  "to, which memory does not show.", "The module's entry in /etc/modules-load.d or similar."))
RATIONALE.setdefault("memory_network_indicators", {}).setdefault(
    "T1071", ("inferred", "Addresses or URLs are present as text in a process that also holds suspicious executable "
              "memory; text in memory is not a connection.",
              "A connection to the address in firewall/proxy logs, or the address inside the flagged region."))
RATIONALE.setdefault("envars_secrets", {}).setdefault(
    "T1552", ("observed", "A secret-named environment variable holds a value in process memory.", ""))

RATIONALE.update({
    "webshell_activity": {"T1505.003": _obs("A web or application server process is the parent of a shell or "
                                            "reconnaissance tool.", "The web shell file and the web request that ran it.")},
    "uac_bypass": {"T1548.002": _obs("An auto-elevating Windows binary is the parent of a shell or script host.",
                                     "The registry key the binary read (for example ms-settings or mscfile).")},
    "service_spawned_shell": {"T1059.004": _obs("A network service is the parent of a Unix shell or interpreter.")},
    "process_ghosting": {"T1055": ("observed", "The process image's file object is deleted or missing: code runs "
                                   "without a file on disk. The exact variant (ghosting, doppelganging, "
                                   "herpaderping) is not determined.", "The NTFS transaction or file history.")},
    "skeleton_key_patch": {"T1556.001": ("observed", "LSASS's Kerberos RC4 routines are redirected: the Skeleton "
                                         "Key patch itself.", "")},
    "vulnerable_driver_loaded": {"T1068": ("inferred", "A driver with a public privilege-escalation vulnerability "
                                           "is loaded; loading it does not prove it was exploited.",
                                           "Kernel callbacks removed or security processes killed after it loaded.")},
    "direct_syscalls": {"T1106": ("observed", "System-call instructions exist in process memory outside ntdll: "
                                  "the native API is called directly.", "")},
    "shell_with_network": {"T1059": _obs("A command shell process owns a network socket."),
                           "T1059.004": _obs("A Unix shell process owns a network socket.")},
    "unix_code_injection": {"T1055": ("inferred", "Writable and executable or anonymous executable memory is "
                                      "consistent with injected code but is also made by JIT engines.",
                                      "An ELF header or shellcode in the region, or threads running from it.")},
    "linux_kernel_hooks": {"T1014": ("observed", "Kernel handlers point to code outside the kernel and all "
                                     "loaded modules.", "")},
    "linux_keyboard_notifier": {"T1056.001": ("observed", "Code is registered to receive every keystroke.",
                                              "The module or code behind the handler.")},
    "linux_shared_creds": {"T1014": ("observed", "A user process shares init's credential structure, which only "
                                     "kernel code can arrange.", "")},
    "linux_fileless_exec": {"T1620": ("observed", "The program runs from memory-only or deleted files.", "")},
    "mac_kernel_hooks": {"T1014": ("observed", "Kernel handler tables point outside the kernel and loaded "
                                   "kexts.", "")},
})


def map_finding(f: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Mapping records for one (non-correlation) finding."""
    out = []
    ev_ids = [e.get("evidence_id") for e in f.get("evidence", []) or [] if isinstance(e, dict) and e.get("evidence_id")]
    for t in attack_ids.techniques_only(f.get("mitre", [])):
        tagged = [e.get("evidence_id") for e in f.get("evidence", []) or []
                  if isinstance(e, dict) and e.get("technique") == t and e.get("evidence_id")]
        ids = tagged or ev_ids
        rationale = RATIONALE.get(f["id"], {})
        basis, why, confirm = rationale.get(t) or rationale.get("*") or RATIONALE.get(f["id"], {}).get(
            t, ("inferred", "The rule's documented technique; no specific rationale is recorded.",
                "Evidence showing the technique's behaviour directly."))
        out.append({"technique": t, "name": attack_ids.name(t), "level": attack_ids.kind(t),
                    "tactics": [f"{x} {attack_ids.name(x)}" for x in attack_ids.tactics_of(t)],
                    "basis": basis, "rationale": why,
                    "confidence": _CONF.get((basis, f.get("tier", "suspicious")), "low"),
                    "finding_id": f["id"], "evidence_ids": ids[:50], "evidence_count": len(ids),
                    "needed_to_confirm": confirm})
    return out


def coverage(findings: List[Dict[str, Any]], include_context: bool = False) -> List[Dict[str, Any]]:
    """
    One row per technique: unique findings (counted once each), evidence records, best confidence.
    Correlations are excluded (they reuse their members' techniques).
    """
    rows: Dict[str, Dict[str, Any]] = {}
    order = {"high": 3, "medium": 2, "low": 1}
    for f in findings:
        if f["id"].startswith("correlation_") or (f.get("tier") == "context" and not include_context):
            continue
        for m in f.get("attack_mappings") or map_finding(f):
            r = rows.setdefault(m["technique"], {"technique": m["technique"], "name": m["name"], "level": m["level"],
                                                 "tactics": m["tactics"], "findings": [], "evidence_records": 0,
                                                 "confidence": "low", "basis": set()})
            if m["finding_id"] not in r["findings"]:
                r["findings"].append(m["finding_id"])
                r["evidence_records"] += m.get("evidence_count", 0)
            r["basis"].add(m["basis"])
            if order[m["confidence"]] > order[r["confidence"]]:
                r["confidence"] = m["confidence"]
    out = []
    for r in rows.values():
        r["finding_count"] = len(r["findings"])
        r["basis"] = "observed" if "observed" in r["basis"] else "inferred"
        out.append(r)
    return sorted(out, key=lambda r: (-r["finding_count"], r["technique"]))
