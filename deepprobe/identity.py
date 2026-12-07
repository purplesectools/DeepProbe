"""
Process identity, assessed separately from process behaviour.

"Not in the baseline" says nothing about whether a program is malicious, and a familiar
name in a familiar folder does not prove it is genuine.  For every process named in a
finding about identity, this adds what memory can and cannot tell us:

  IdentityAssessment   path, parent, start time, loaded-module count, and what is unverifiable
                       from memory alone (no file hash or signature)
  BehaviourAssessment  the other findings about the same process
"""

from __future__ import annotations

from typing import Dict, List

from .engines import Ctx, pid_of
from .engines.common import processes
from .util import s

IDENTITY_RULES = {"unknown_process_name", "verinfo_mismatch", "exec_from_tmp"}
BEHAVIOUR_TITLES = {
    "injected_code_executing": "runs code from injected memory",
    "malfind_injection": "has suspicious executable memory",
    "threads_start_outside_module": "has threads starting outside any file",
    "vad_exec_private": "has private writable+executable memory",
    "handles_lsass_access": "holds a handle to lsass.exe",
    "suspicious_cmdline_args": "has a suspicious command line",
    "psxview_hidden": "is hidden from a process list",
}


def annotate_identity(findings: List[dict], ctx: Ctx) -> None:
    procs = processes(ctx)
    modules: Dict[str, int] = {}
    for r in ctx.rows("windows.dlllist"):
        pid = s(r.get("PID"))
        modules[pid] = modules.get(pid, 0) + 1
    behaviour: Dict[str, List[str]] = {}
    for f in findings:
        if f["id"] in BEHAVIOUR_TITLES:
            for e in f.get("evidence", []):
                pid = pid_of(e)
                if pid and BEHAVIOUR_TITLES[f["id"]] not in behaviour.setdefault(pid, []):
                    behaviour[pid].append(BEHAVIOUR_TITLES[f["id"]])
    for f in findings:
        if f["id"] not in IDENTITY_RULES:
            continue
        for e in f.get("evidence", []):
            pid = pid_of(e)
            p = procs.get(pid)
            if not p:
                continue
            parent = procs.get(p.get("ppid", ""), {})
            facts = [f"path {p.get('path') or 'not recovered'}",
                     f"parent {parent.get('name', '?')} (PID {p.get('ppid', '?')})" if p.get("ppid") else "parent unknown",
                     f"started {p.get('create_time') or 'unknown'}"]
            if pid in modules:
                facts.append(f"{modules[pid]} loaded modules")
            e["IdentityAssessment"] = ("; ".join(facts) + ". File hash and signature cannot be checked from memory "
                                       "alone, so a familiar name or folder does not prove the file is genuine.")
            b = behaviour.get(pid, [])
            e["BehaviourAssessment"] = ("This process " + ", ".join(b) + " (see those findings)." if b else
                                        "No behavioural finding about this process.")
