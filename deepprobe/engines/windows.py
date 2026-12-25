"""Windows detection engines, written against Volatility 3 v2.28 column names."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List

from ..util import (basename, compile_literal_list, compile_regex_list, hexdump_to_ascii, hexs, name_matches,
                    normalize_win_path, s, safe_regex, to_int, truthy, unique)
from ..memory import (LOWEST_VALID_ADDRESS, REGION_ASSESSMENTS, THREAD_UNAVAILABLE, MemoryIndex, assess_region,
                      parse_hexdump, region_evidence, shared_payloads, thread_evidence)
from . import Ctx, engine
from .common import PROC_REQ, processes

W = ("windows",)

# Tools responders use to capture memory; their presence is expected in the image they produced.
ACQUISITION_TOOLS = ["dumpit.exe", "winpmem.exe", "winpmem_mini_x64.exe", "winpmem_mini_x86.exe", "go-winpmem.exe",
                     "ramcapture.exe", "ramcapture64.exe", "magnetramcapture.exe", "mrc.exe", "ftkimager.exe",
                     "belkasoftlivercapturer.exe", "surge.exe", "comae-toolkit.exe", "avml", "lime"]

# Core OS processes that legitimately touch other processes, tokens and lsass.
SYSTEM_PROCS = ["system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
                "lsaiso.exe", "winlogon.exe", "svchost.exe", "msmpeng.exe", "mssense.exe", "nissrv.exe",
                "wmiprvse.exe", "taskmgr.exe", "memcompression", "secure system", "lsm.exe", "werfault.exe",
                "sgrmbroker.exe", "searchindexer.exe", "fontdrvhost.exe", "dwm.exe", "conhost.exe",
                "taskeng.exe", "audiodg.exe"]

# ---------------------------------------------------------------------------
# Process engines (all OSes share unknown_process_name / exec_from_tmp)
# ---------------------------------------------------------------------------


@engine("unknown_process_name", requires=PROC_REQ)
def unknown_process_name(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    allowed = ctx.bl(f"process_whitelist.{ctx.os}", []) or []
    out = []
    for p in processes(ctx).values():
        name = p.get("name", "")
        if not name or name_matches(name, allowed):
            continue
        if ctx.os == "linux" and (p.get("ppid") == "2" or p.get("pid") == "2"):
            continue  # kernel threads (kworker/…, ksoftirqd/…)
        out.append({"pid": p["pid"], "name": name, "path": p.get("path", "")})
    return out


@engine("exec_from_tmp", requires=PROC_REQ)
def exec_from_tmp(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = compile_regex_list(params.get("temp_like_paths"))
    if not rx:
        return []
    # Memory-capture tools are run from the desktop/downloads by the responder who took the image.
    ignore = [s(x).lower() for x in params.get("ignore_processes", ACQUISITION_TOOLS)]
    return [{"pid": p["pid"], "name": p.get("name", ""), "path": p["path"]}
            for p in processes(ctx).values()
            if p.get("path") and rx.search(p["path"])
            and not name_matches(p.get("name", ""), ignore) and not name_matches(basename(p["path"]), ignore)]


@engine("psxview_hidden", requires={"windows": ["windows.malware.psxview", "windows.pslist"]}, oses=W)
def psxview_hidden(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    A process found by scanning (psscan/thrdscan/csrss) but absent from the active
    process list.  Volatility 3 psxview emits one row per process *per offset*
    (virtual and physical), so a live process appears with pslist=True in one row
    and pslist=False in another: results are combined per PID, and any PID that
    windows.pslist itself lists is never "hidden".
    """
    listed = {s(r.get("PID")) for r in ctx.rows("windows.pslist")}
    by_pid: Dict[str, dict] = {}
    for r in ctx.rows("windows.malware.psxview"):
        pid = s(r.get("PID"))
        agg = by_pid.setdefault(pid, {"name": s(r.get("Name")), "pslist": False, "psscan": False,
                                      "thrdscan": False, "csrss": False, "exited": False})
        for col in ("pslist", "psscan", "thrdscan", "csrss"):
            agg[col] = agg[col] or truthy(r.get(col))
        agg["exited"] = agg["exited"] or bool(s(r.get("Exit Time")))
    out = []
    for pid, a in by_pid.items():
        if a["pslist"] or pid in listed or a["exited"]:
            continue  # visible, or terminated processes legitimately drop off the list
        if a["psscan"] or a["thrdscan"] or a["csrss"]:
            out.append({"pid": pid, "name": a["name"], "pslist": "False", "psscan": str(a["psscan"]),
                        "thrdscan": str(a["thrdscan"]), "csrss": str(a["csrss"])})
    return out


@engine("parent_child_analysis", requires=PROC_REQ, oses=W)
def parent_child_analysis(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    child = s(params.get("child_process") or "cmd.exe").lower()
    good = [s(p).lower() for p in params.get("known_good_parents", [])]
    allow = ctx.bl("parent_child_allowlist", []) or []
    procs = processes(ctx)
    out = []
    for p in procs.values():
        if s(p.get("name")).lower() != child:
            continue
        parent = procs.get(p.get("ppid", ""), {})
        pname = s(parent.get("name"))
        if not parent or pname.lower() in good:
            continue
        if any(_pc_allowed(e, pname, p["name"]) for e in allow):
            continue
        out.append({"pid": p["pid"], "name": p["name"], "parent_name": pname, "ppid": p.get("ppid", ""),
                    "parent_pid": p.get("ppid", ""), "command_line": p.get("cmdline", "")})
    return out


def _pc_allowed(entry: dict, parent: str, child: str) -> bool:
    pr, cr = safe_regex(entry.get("parent_process_regex")), safe_regex(entry.get("child_process_regex"))
    if pr and cr and pr.search(parent) and cr.search(child):
        return True
    pn, cn = s(entry.get("parent_process_name")).lower(), s(entry.get("child_process_name")).lower()
    return bool(pn and cn and pn == parent.lower() and cn == child.lower())


_WMI_PARENTS = re.compile(r"^(wmiprvse|wmic|mmc)\.exe$", re.I)
_WMI_CHILDREN = re.compile(r"^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|msiexec|"
                           r"cmstp|odbcconf|regasm|regsvcs|installutil|sdbinst)\.exe$", re.I)


@engine("wmi_suspicious_spawn", requires=PROC_REQ, oses=W)
def wmi_suspicious_spawn(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    procs = processes(ctx)
    out = []
    for p in procs.values():
        if not _WMI_CHILDREN.search(p.get("name", "")):
            continue
        parent = procs.get(p.get("ppid", ""), {})
        if _WMI_PARENTS.search(parent.get("name", "")):
            out.append({"pid": p["pid"], "name": p["name"], "parent_pid": p["ppid"], "ppid": p["ppid"],
                        "parent_name": parent["name"], "command_line": p.get("cmdline", ""),
                        "Notes": f"'{parent['name']}' (WMI/MMC) spawned '{p['name']}' - common sign of "
                                 "remote execution via WMI (T1047)."})
    return out


# ---------------------------------------------------------------------------
# Code injection / memory engines
# ---------------------------------------------------------------------------

# Memory engines share one evidence model (deepprobe/memory.py): every executable region is
# assessed once and reported by exactly one rule - the strongest that applies - so the same
# region is never counted as several independent findings.
#
# A requirement group "a|b" waits for every planned alternative and needs one to succeed, so
# "windows.vadinfo|windows.malware.malfind" means "wait for vadinfo if it was planned, but run
# on malfind alone if vadinfo failed".
MEM_REQ = {"windows": ["windows.malware.malfind", "windows.vadinfo|windows.malware.malfind",
                       "windows.malware.suspicious_threads|windows.malware.malfind"]}


def memory_index(ctx: Ctx) -> MemoryIndex:
    names = ("windows.vadinfo", "windows.malware.malfind", "windows.malware.suspicious_threads")
    return ctx.memo("memory_index", lambda: MemoryIndex(ctx.rows("windows.vadinfo"),
                                                        ctx.rows("windows.malware.malfind"),
                                                        ctx.rows("windows.malware.suspicious_threads")),
                    ctx.available(*names))


def _assessed_regions(ctx: Ctx, params: Dict[str, Any]):
    idx = memory_index(ctx)
    ignore = [s(x).lower() for x in params.get("ignore_processes", [])]
    regions = [r for r in idx.flagged_regions() if not (ignore and name_matches(r.process, ignore))]
    peers = shared_payloads(regions)
    return [(r, assess_region(r), peers) for r in regions]


@engine("injected_code_executing", requires=MEM_REQ, oses=W)
def injected_code_executing(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """A PE image in private executable memory with threads running from it (malfind + threads)."""
    return [region_evidence(r, peers) for r, a, peers in _assessed_regions(ctx, params)
            if a == "injected_pe_executing"]


@engine("executable_memory_context", requires=MEM_REQ, oses=W)
def executable_memory_context(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Regions malfind flagged that, on inspection, hold no code (empty allocations, heap sections)."""
    return [region_evidence(r, peers) for r, a, peers in _assessed_regions(ctx, params)
            if REGION_ASSESSMENTS[a][1] == "context" and r.malfind]


@engine("malfind_injection", requires={"windows": MEM_REQ["windows"],
                                       "linux": ["linux.malware.malfind"], "macos": ["mac.malfind"]})
def malfind_injection(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    if ctx.os == "windows":
        # Suspicious regions only; confirmed injections and empty/heap regions have their own rules.
        return [region_evidence(r, peers) for r, a, peers in _assessed_regions(ctx, params)
                if REGION_ASSESSMENTS[a][1] == "suspicious" and r.malfind]
    plugin = {"linux": "linux.malware.malfind", "macos": "mac.malfind"}[ctx.os]
    kw = compile_literal_list(params.get("keywords"))
    ignore = [s(x).lower() for x in params.get("ignore_processes", [])]
    out = []
    for r in ctx.rows(plugin):
        if ignore and name_matches(s(r.get("Process")), ignore):
            continue
        head = parse_hexdump(r.get("Hexdump"))
        if head and head.count(0) / len(head) >= 0.9:
            continue  # empty allocation: no code to inspect
        notes = []
        if head and head[:2] == b"MZ":
            notes.append("PE header (MZ) in private executable memory")
        elif head and head[:4] == b"\x7fELF":
            notes.append("ELF header in anonymous executable memory")
        if kw:
            m = kw.search(hexdump_to_ascii(s(r.get("Hexdump")))) or kw.search(s(r.get("Disasm")))
            if m:
                notes.append(f"keyword hit: {m.group(0)}")
        out.append({"pid": s(r.get("PID")), "process": s(r.get("Process")),
                    "Start": hexs(r.get("Start VPN", r.get("Start"))),
                    "End": hexs(r.get("End VPN", r.get("End"))),
                    "Protection": s(r.get("Protection")), "Notes": "; ".join(notes)})
    return out


@engine("hollowed_process", requires={"windows": ["windows.malware.hollowprocesses"]}, oses=W)
def hollowed_process(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    return [{"pid": s(r.get("PID")), "name": s(r.get("Process")), "Details": s(r.get("Notes"))}
            for r in ctx.rows("windows.malware.hollowprocesses")]


@engine("ldr_unlinked_module", requires={"windows": ["windows.malware.ldrmodules"]}, oses=W)
def ldr_unlinked_module(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx_temp = compile_regex_list(params.get("temp_like_paths"))
    code_ext = re.compile(r"\.(dll|exe|sys|drv|ocx|cpl|scr|com)$", re.I)
    out = []
    for r in ctx.rows("windows.malware.ldrmodules"):
        path = s(r.get("MappedPath"))
        if s(r.get("Pid")) in ("4", "0") or not code_ext.search(path):
            continue  # System has no PEB; fonts/.mui/.nls are mapped data, not loaded code
        if re.search(r"\\(syswow64|winsxs\\x86_)", path, re.I):
            continue  # 32-bit modules live in the WoW64 loader lists, which ldrmodules does not walk
        inload, ininit, inmem = truthy(r.get("InLoad")), truthy(r.get("InInit")), truthy(r.get("InMem"))
        reasons = []
        usual = re.match(r"^\\(windows|program files( \(x86\))?|programdata\\microsoft)\\", path, re.I)
        if path and not inload and not inmem and not usual:
            # Images mapped from C:\Windows or Program Files without being in the lists are usually
            # resource/version loads (LoadLibraryEx as data); from elsewhere they are suspicious.
            reasons.append("image mapped from an unusual location and missing from PEB load lists")
        if path and rx_temp and rx_temp.search(path):
            reasons.append("module mapped from a user-writable/temp path")
        if reasons:
            out.append({"pid": s(r.get("Pid")), "name": s(r.get("Process")), "Base": hexs(r.get("Base")),
                        "InLoad": inload, "InInit": ininit, "InMem": inmem, "MappedPath": path,
                        "Notes": "; ".join(reasons)})
    return out


@engine("vad_private_rx", requires={"windows": ["windows.vadinfo", "windows.pslist",
                                                "windows.malware.malfind|windows.vadinfo",
                                                "windows.malware.suspicious_threads|windows.vadinfo"]}, oses=W)
def vad_private_rx(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Private, file-less, writable+executable memory that no stronger memory rule already
    reports and that is not known to be empty (classic shellcode staging).
    """
    jit = [s(x).lower() for x in params.get("jit_process_allowlist", [
        "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "msedgewebview2.exe", "teams.exe",
        "code.exe", "slack.exe", "discord.exe", "java.exe", "javaw.exe", "node.exe"])]
    prot_rx = re.compile(r"PAGE_EXECUTE_(READWRITE|WRITECOPY)" if params.get("require_executable", True)
                         else r"PAGE_EXECUTE", re.I)
    wow64 = {s(r.get("PID")) for r in ctx.rows("windows.pslist") if truthy(r.get("Wow64"))}
    idx = memory_index(ctx)
    out = []
    for pid, regs in idx.vads.items():
        if pid in wow64:
            continue  # the WoW64 layer creates private RWX regions in 32-bit processes
        for r in regs:
            if not prot_rx.search(r.protection) or not r.private or r.file:
                continue
            if name_matches(r.process, jit):
                continue
            if r.malfind or r.threads:
                continue  # assessed and reported by the malfind/injection rules
            out.append({"pid": r.pid, "process": r.process, "Start": hex(r.start), "End": hex(r.end),
                        "Size": r.size, "Protection": r.protection, "VadTag": r.tag, "Memory": "private",
                        "Assessment": "executable_private_unseen",
                        "Why": "Private writable+executable memory; its content was not inspected by malfind.",
                        "region": r.key})
    return out


THREAD_REQ = {"windows": ["windows.malware.suspicious_threads|windows.thrdscan",
                          "windows.vadinfo|windows.malware.suspicious_threads|windows.thrdscan",
                          "windows.malware.malfind|windows.malware.suspicious_threads|windows.thrdscan"]}


@engine("threads_start_outside_module", requires=THREAD_REQ, oses=W)
def threads_start_outside_module(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Threads that start in executable memory with no file behind it.  Each start address is
    classified first; null and impossible addresses go to thread_start_unavailable.  Threads
    inside a region already reported as an injected image are listed on that region instead.
    """
    ignore = [s(x).lower() for x in params.get("ignore_processes", ["sppsvc.exe"])]
    if ctx.rows("windows.malware.suspicious_threads"):
        idx = memory_index(ctx)
        injected = {r.key for r, a, _ in _assessed_regions(ctx, {}) if a == "injected_pe_executing"}
        out = []
        for th in idx.threads.values():
            if name_matches(th["process"], ignore) or th["class"] in THREAD_UNAVAILABLE | {"in_module"}:
                continue
            if th.get("region") in injected:
                continue
            out.append(thread_evidence(th))
        return out
    out = []
    for r in ctx.rows("windows.thrdscan"):
        pid = s(r.get("PID"))
        if pid in ("0", "4") or s(r.get("ExitTime")):
            continue
        addr = to_int(r.get("Win32StartAddress"))
        if addr and addr >= LOWEST_VALID_ADDRESS and not s(r.get("Win32StartPath")):
            out.append({"pid": pid, "TID": s(r.get("TID")), "Address": hex(addr), "AddressClass": "outside_modules",
                        "Meaning": "thread start address is not inside any loaded module (thrdscan)"})
    return out


@engine("thread_start_unavailable", requires={"windows": ["windows.malware.suspicious_threads",
                                                         "windows.vadinfo|windows.malware.suspicious_threads",
                                                         "windows.malware.malfind|windows.malware.suspicious_threads"]},
        oses=W)
def thread_start_unavailable(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Threads Volatility flagged whose start address is null or impossible: data gap, not execution."""
    return [thread_evidence(th) for th in memory_index(ctx).threads.values() if th["class"] in THREAD_UNAVAILABLE]


@engine("iat_redirection", requires={"windows": ["windows.iat", "windows.dlllist"]}, oses=W)
def iat_redirection(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    An import resolved to an address outside every module loaded in the process
    points into private memory: a hook.  Imports that land in another module
    are ignored because API-set forwarding does that legitimately.
    """
    ranges: Dict[str, List[tuple]] = defaultdict(list)
    for r in ctx.rows("windows.dlllist"):
        base, size = to_int(r.get("Base")), to_int(r.get("Size"))
        if base is not None and size:
            ranges[s(r.get("PID"))].append((base, base + size, s(r.get("Name"))))
    out = []
    for r in ctx.rows("windows.iat"):
        pid, addr = s(r.get("PID")), to_int(r.get("Address"))
        if not addr or pid not in ranges:
            continue
        if truthy(r.get("Bound")):
            continue  # bound imports hold link-time addresses, stale once ASLR rebases the DLL
        if any(lo <= addr < hi for lo, hi, _ in ranges[pid]):
            continue
        out.append({"pid": pid, "name": s(r.get("Name")), "Library": s(r.get("Library")),
                    "Function": s(r.get("Function")), "Address": hexs(addr),
                    "Notes": "import resolves outside every loaded module"})
    return unique(out, ("pid", "Function", "Address"))


@engine("entropy_anomaly", requires={"windows": []}, oses=W)
def entropy_anomaly(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    # Volatility does not return region contents in vadinfo; the old engine
    # computed entropy over text it could never see.  Kept registered so the
    # rule can be re-enabled once region dumping is added.
    return []


# ---------------------------------------------------------------------------
# Handles, privileges, credential access
# ---------------------------------------------------------------------------

PROCESS_RIGHTS = {
    "PROCESS_TERMINATE": 0x1, "PROCESS_CREATE_THREAD": 0x2, "PROCESS_SET_SESSIONID": 0x4,
    "PROCESS_VM_OPERATION": 0x8, "PROCESS_VM_READ": 0x10, "PROCESS_VM_WRITE": 0x20, "PROCESS_DUP_HANDLE": 0x40,
    "PROCESS_CREATE_PROCESS": 0x80, "PROCESS_SET_QUOTA": 0x100, "PROCESS_SET_INFORMATION": 0x200,
    "PROCESS_QUERY_INFORMATION": 0x400, "PROCESS_SUSPEND_RESUME": 0x800,
    "PROCESS_QUERY_LIMITED_INFORMATION": 0x1000,
    "DELETE": 0x10000, "READ_CONTROL": 0x20000, "WRITE_DAC": 0x40000, "WRITE_OWNER": 0x80000,
}
THREAD_RIGHTS = {
    "THREAD_TERMINATE": 0x1, "THREAD_SUSPEND_RESUME": 0x2, "THREAD_GET_CONTEXT": 0x8, "THREAD_SET_CONTEXT": 0x10,
    "THREAD_SET_INFORMATION": 0x20, "THREAD_QUERY_INFORMATION": 0x40, "THREAD_SET_THREAD_TOKEN": 0x80,
    "THREAD_IMPERSONATE": 0x100, "THREAD_DIRECT_IMPERSONATION": 0x200,
    "DELETE": 0x10000, "WRITE_DAC": 0x40000, "WRITE_OWNER": 0x80000,
}
_HANDLE_TARGET = re.compile(r"^(?P<name>.+?)\s+Pid\s+(?P<pid>\d+)$", re.I)
_THREAD_TARGET = re.compile(r"Tid\s+\d+\s+Pid\s+(?P<pid>\d+)", re.I)


def _rights_mask(table: Dict[str, int], selector: str | None, explicit: List[str] | None) -> int:
    """Build a bitmask from rule params: an explicit list of names, or a regex over right names."""
    names = set(explicit or [])
    rx = safe_regex(selector)
    if rx:
        names |= {n for n in table if rx.search(n)}
    return sum(table[n] for n in names if n in table)


def decode_rights(mask: int, table: Dict[str, int]) -> List[str]:
    return [n for n, bit in table.items() if mask & bit == bit]


@engine("handles_dangerous_access", requires={"windows": ["windows.handles", "windows.pslist"]}, oses=W)
def handles_dangerous_access(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Process/thread handles that one process holds on *another* process with
    the configured rights.  GrantedAccess is a numeric mask in Volatility 3, so
    the rule's right names are converted to bits.
    """
    pmask = _rights_mask(PROCESS_RIGHTS, params.get("access_regex"), params.get("rights"))
    tmask = _rights_mask(THREAD_RIGHTS, params.get("access_regex"), params.get("rights"))
    target_rx = safe_regex(params.get("target_process_regex"))
    ignore = [s(x).lower() for x in params.get("ignore_processes", SYSTEM_PROCS)]
    procs = processes(ctx)
    out = []
    for r in ctx.rows("windows.handles"):
        htype = s(r.get("Type"))
        if htype not in ("Process", "Thread"):
            continue
        access = to_int(r.get("GrantedAccess")) or 0
        table, want = (PROCESS_RIGHTS, pmask) if htype == "Process" else (THREAD_RIGHTS, tmask)
        if not want or not access & want:
            continue
        req_pid, req_name = s(r.get("PID")), s(r.get("Process"))
        if name_matches(req_name, ignore):
            continue
        name = s(r.get("Name"))
        m = _HANDLE_TARGET.match(name) if htype == "Process" else _THREAD_TARGET.search(name)
        if not m:
            continue
        tgt_pid = m.group("pid")
        tgt_name = m.groupdict().get("name") or procs.get(tgt_pid, {}).get("name", "")
        if tgt_pid == req_pid:
            continue
        if procs.get(tgt_pid, {}).get("ppid") == req_pid or procs.get(req_pid, {}).get("ppid") == tgt_pid:
            continue  # the creating parent gets PROCESS_ALL_ACCESS to its child
        if target_rx and not target_rx.search(tgt_name):
            continue
        out.append({"pid": req_pid, "requestor_pid": req_pid, "requestor_name": req_name, "name": req_name,
                    "target_pid": tgt_pid, "target_name": tgt_name, "HandleType": htype,
                    "GrantedAccess": hex(access), "Rights": ", ".join(decode_rights(access & want, table))})
    return unique(out, ("pid", "target_pid", "GrantedAccess"))


_SENSITIVE_PRIVS = ("SeDebugPrivilege", "SeImpersonatePrivilege", "SeTcbPrivilege",
                    "SeAssignPrimaryTokenPrivilege")


@engine("token_impersonation", requires={"windows": ["windows.privileges"]}, oses=W)
def token_impersonation(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Sensitive privileges that a process *explicitly* enabled (Enabled but not
    Default).  Tools such as mimikatz (privilege::debug) and potato exploits
    leave exactly this trace; ordinary programs inherit these privileges disabled.
    """
    wanted = params.get("privileges") or list(_SENSITIVE_PRIVS)
    ignore = [s(x).lower() for x in params.get("ignore_processes", SYSTEM_PROCS)]
    out = []
    for r in ctx.rows("windows.privileges"):
        priv, attrs = s(r.get("Privilege")), s(r.get("Attributes"))
        if priv not in wanted:
            continue
        if "Present" not in attrs or "Enabled" not in attrs or "Default" in attrs:
            continue
        if name_matches(s(r.get("Process")), ignore):
            continue
        out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "privilege": priv,
                    "attributes": attrs,
                    "Notes": f"{priv} explicitly enabled (not a default) - typical of credential theft or "
                             "token impersonation tooling."})
    return out


_CRED_TOOLS = re.compile(r"(procdump(64)?(\.exe)?\s.*-ma|comsvcs(\.dll)?[ ,]+#?\s*(minidump|24)|out-minidump|"
                         r"mimikatz|sekurlsa|lsadump|wce\.exe|fgdump|pwdumpx?|ntdsutil.*(ifm|snapshot)|"
                         r"lazagne|safetykatz|nanodump|pypykatz|dumpert|handlekatz)", re.I)


@engine("lsass_credential_dump", requires={"windows": ["windows.cmdline", "windows.filescan"]}, oses=W)
def lsass_credential_dump(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("windows.cmdline"):
        args = s(r.get("Args"))
        m = _CRED_TOOLS.search(args)
        if m or re.search(r"lsass.*\.dmp|\.dmp.*lsass", args, re.I):
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "command_line": args,
                        "Notes": f"Credential-dumping command line ({m.group(0) if m else 'lsass dump'})."})
    for r in ctx.rows("windows.filescan"):
        name = s(r.get("Name"))
        if re.search(r"lsass[^\\/]*\.(dmp|bin|zip)$", name, re.I):
            out.append({"Offset": hexs(r.get("Offset")), "Path": name,
                        "Notes": "LSASS memory dump file present on disk."})
    return out


# ---------------------------------------------------------------------------
# Command lines, LOLBins, AMSI/ETW
# ---------------------------------------------------------------------------

def _cmdline_allowed(entry: dict, name: str, cmd: str) -> bool:
    rx = safe_regex(entry.get("regex"))
    pname = s(entry.get("process_name")).lower()
    if pname and pname != name.lower():
        return False
    if rx and rx.search(cmd):
        return True
    if "exact" in entry and entry["exact"] == cmd:
        return True
    if "contains" in entry and s(entry["contains"]).lower() in cmd.lower():
        return True
    return False


@engine("suspicious_cmdline", requires={"windows": ["windows.cmdline"]}, oses=W)
def suspicious_cmdline(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = compile_literal_list(params.get("suspicious_keywords"))
    if not rx:
        return []
    allow = ctx.bl("command_line_allowlist", []) or []
    out = []
    for r in ctx.rows("windows.cmdline"):
        name, cmd = s(r.get("Process")), s(r.get("Args"))
        if not cmd or any(_cmdline_allowed(e, name, cmd) for e in allow):
            continue
        m = rx.search(cmd)
        if m:
            out.append({"pid": s(r.get("PID")), "name": name, "command_line": cmd, "keyword": m.group(0)})
    return out


_LOLBIN_PATTERNS = [
    (re.compile(r"certutil(\.exe)?\s+.*(-urlcache|-decode|-verifyctl)", re.I), "certutil_download_decode",
     "certutil used as a download cradle or base64 decoder (T1105/T1140)"),
    (re.compile(r"mshta(\.exe)?\s+[\"']?(https?://|javascript:|vbscript:)", re.I), "mshta_remote",
     "mshta executing remote or inline script (T1218.005)"),
    (re.compile(r"rundll32(\.exe)?\s+.*javascript:", re.I), "rundll32_javascript",
     "rundll32 running JScript (T1218.011)"),
    (re.compile(r"wmic(\.exe)?\s+.*/node:", re.I), "wmic_remote_node", "wmic /node: remote execution (T1047)"),
    (re.compile(r"msiexec(\.exe)?\s+.*(https?://)", re.I), "msiexec_remote_install",
     "msiexec installing a remote MSI (T1218.007)"),
    (re.compile(r"regsvr32(\.exe)?\s+.*/i:\s*https?:", re.I), "regsvr32_squiblydoo",
     "regsvr32 remote scriptlet - Squiblydoo (T1218.010)"),
    (re.compile(r"cmstp(\.exe)?\s+.*/s\s+.*\.inf", re.I), "cmstp_uac_bypass", "cmstp INF execution (T1218.003)"),
    (re.compile(r"odbcconf(\.exe)?\s+.*regsvr", re.I), "odbcconf_regsvr", "odbcconf proxy DLL load (T1218.008)"),
    (re.compile(r"(installutil|regasm|regsvcs)(\.exe)?\s+.*(https?://|/u\s)", re.I), "dotnet_proxy_exec",
     ".NET proxy execution via installutil/regasm/regsvcs (T1218)"),
    (re.compile(r"bitsadmin(\.exe)?\s+.*/transfer", re.I), "bitsadmin_transfer", "bitsadmin download (T1197)"),
    (re.compile(r"powershell(\.exe)?.*\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I), "powershell_encoded",
     "PowerShell with an encoded command (T1059.001)"),
]


_LOLBIN_TECHNIQUE = {
    "certutil_download_decode": "T1105", "mshta_remote": "T1218.005", "rundll32_javascript": "T1218.011",
    "wmic_remote_node": "T1047", "msiexec_remote_install": "T1218.007", "regsvr32_squiblydoo": "T1218.010",
    "cmstp_uac_bypass": "T1218.003", "odbcconf_regsvr": "T1218.008", "dotnet_proxy_exec": "T1218.009",
    "bitsadmin_transfer": "T1197", "powershell_encoded": "T1027.010",
}


@engine("lolbin_enhanced", requires={"windows": ["windows.cmdline"]}, oses=W)
def lolbin_enhanced(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("windows.cmdline"):
        cmd = s(r.get("Args"))
        for rx, lid, note in _LOLBIN_PATTERNS:
            if rx.search(cmd):
                out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "command_line": cmd[:500],
                            "lolbin": lid, "technique": _LOLBIN_TECHNIQUE.get(lid, "T1218"), "Notes": note})
                break
    return out


_AMSI_RX = re.compile(r"(amsiScanBuffer|amsiContext|amsiInitFailed|AmsiUtils|amsiBypass|"
                      r"\[Ref\]\.Assembly\.GetType[^;]*AMSI|"
                      r"Set-MpPreference\s+.*-Disable(Realtime|Behavior|IOAV|ScriptScanning)\w*\s+\$?true|"
                      r"Add-MpPreference\s+.*-Exclusion(Path|Process|Extension)|DisableAntiSpyware)", re.I)


@engine("amsi_bypass", requires={"windows": ["windows.cmdline", "windows.malware.malfind"]}, oses=W)
def amsi_bypass(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("windows.cmdline"):
        cmd = s(r.get("Args"))
        m = _AMSI_RX.search(cmd)
        if m:
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "command_line": cmd[:500],
                        "pattern": m.group(0), "Notes": "AMSI / Defender tampering in command line."})
    for r in ctx.rows("windows.malware.malfind"):
        m = _AMSI_RX.search(hexdump_to_ascii(s(r.get("Hexdump"))))
        if m:
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "pattern": m.group(0),
                        "Notes": "AMSI-related string inside injected memory."})
    return out


_ETW_CMD_RX = re.compile(r"(wevtutil(\.exe)?\s+(cl|clear-log)\b|wevtutil(\.exe)?\s+sl\s+.*/e:false|"
                         r"auditpol(\.exe)?\s+/(set|clear).*(/success:disable|/failure:disable|/clear)|"
                         r"Clear-EventLog|Remove-EventLog|Limit-EventLog|Stop-Service\s+.*EventLog|"
                         r"logman(\.exe)?\s+(stop|delete|update\s+trace).*(EventLog|-ets))", re.I)


@engine("etw_patching", requires={"windows": ["windows.cmdline", "windows.etwpatch"]}, oses=W)
def etw_patching(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("windows.etwpatch"):
        out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "dll": s(r.get("DLL")),
                    "function": s(r.get("Function")), "opcode": s(r.get("Opcode")), "technique": "T1685",
                    "Notes": "ETW function patched in memory (windows.etwpatch)."})
    for r in ctx.rows("windows.cmdline"):
        cmd = s(r.get("Args"))
        m = _ETW_CMD_RX.search(cmd)
        if m:
            clear = re.search(r"wevtutil(\.exe)?\s+(cl|clear-log)\b|Clear-EventLog|Remove-EventLog", m.group(0), re.I)
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "command_line": cmd[:500],
                        "pattern": m.group(0), "technique": "T1685.005" if clear else "T1685.001",
                        "Notes": "Event log / audit / ETW disablement command."})
    return out


# ---------------------------------------------------------------------------
# Ransomware
# ---------------------------------------------------------------------------

_RANSOM_EXT = re.compile(r"\.(wncry|wncryt|wnry|locky|zepto|odin|cerber\d?|crypz|cryp1|ryk|ryuk|conti|lockbit|"
                         r"hive|babyk|phobos|makop|djvu|stop|encrypted|enc[0-9]{0,2}|crypted|crinf|r5a|xtbl)$", re.I)
_RANSOM_NAME = re.compile(r"(@?wanadecryptor@?|@please_read_me@|decrypt[_ -]?(files?|instructions?|my[_ -]?files)|"
                          r"how[_ -]?to[_ -]?(decrypt|recover|restore)|restore[_ -]?my[_ -]?files|_readme\.txt$|"
                          r"readme[_ -]?for[_ -]?decrypt|!!!.*(decrypt|recover)|recovery[_ -]?key|your[_ -]?files)",
                          re.I)
_SHADOW_CMD = re.compile(r"(vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)|"
                         r"wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|backup|systemstatebackup)|"
                         r"bcdedit(\.exe)?\s+.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|"
                         r"Get-WmiObject\s+Win32_Shadowcopy.*Delete|cipher(\.exe)?\s+/w:)", re.I)


@engine("ransomware_indicators", requires={"windows": PROC_REQ["windows"] + ["windows.filescan"]}, oses=W)
def ransomware_indicators(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Ransomware traces a non-specialist should never miss: decryptor/ransom-note
    processes and files, known encrypted-file extensions, and shadow-copy /
    backup destruction commands.
    """
    out = []
    for p in processes(ctx).values():
        target = f"{p.get('name', '')} {basename(p.get('path', ''))}"
        if _RANSOM_NAME.search(target):
            out.append({"pid": p["pid"], "name": p.get("name", ""), "path": p.get("path", ""),
                        "indicator": "ransom decryptor / note process"})
        m = _SHADOW_CMD.search(p.get("cmdline", ""))
        if m:
            out.append({"pid": p["pid"], "name": p.get("name", ""), "command_line": p.get("cmdline", "")[:400],
                        "indicator": f"shadow copy / backup destruction ({m.group(0)})"})
    for r in ctx.rows("windows.filescan"):
        path = s(r.get("Name"))
        fname = basename(path)
        if _RANSOM_EXT.search(fname):
            out.append({"Offset": hexs(r.get("Offset")), "Path": path, "indicator": "ransomware file extension"})
        elif _RANSOM_NAME.search(fname):
            out.append({"Offset": hexs(r.get("Offset")), "Path": path, "indicator": "ransom note / decryptor file"})
    return unique(out, ("pid", "Path", "indicator"))


# ---------------------------------------------------------------------------
# Secrets and console history
# ---------------------------------------------------------------------------

_SECRET_NAME = r"(pass(word|wd|phrase)?|pwd|secret|token|api[_ -]?key|credential|private[_ -]?key|\brar\b|\bzip\b|\b7z\b)"


@engine("envars_secrets", requires={"windows": ["windows.envars"], "linux": ["linux.envars"]},
        oses=("windows", "linux"))
def envars_secrets(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Environment variables whose *name* looks like a secret (passwords, tokens,
    archive passwords).  One evidence item per distinct variable/value, listing
    the processes that inherited it.
    """
    rx = safe_regex(params.get("name_regex") or _SECRET_NAME)
    ignore = {s(v).upper() for v in params.get("ignore_variables", [])}
    groups: Dict[tuple, list] = {}
    for r in ctx.rows("windows.envars", "linux.envars"):
        var = s(r.get("Variable") or r.get("KEY"))
        val = s(r.get("Value") if "Value" in r else r.get("VALUE"))
        if not var or var.upper() in ignore or not rx.search(var):
            continue
        groups.setdefault((var, val), []).append(f"{s(r.get('Process') or r.get('COMM'))}({s(r.get('PID'))})")
    return [{"Variable": var, "Value": val, "process_count": len(procs), "processes": ", ".join(procs[:12]),
             "Notes": "Secret-looking environment variable; set by a user or script, inherited by child processes."}
            for (var, val), procs in groups.items()]


@engine("console_history", requires={"windows": ["windows.cmdscan|windows.consoles"]}, oses=W)
def console_history(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Commands typed into cmd.exe consoles (windows.cmdscan on Win7-10, windows.consoles on Win10+)."""
    out = []
    for plugin in ("windows.cmdscan", "windows.consoles"):
        for r in ctx.rows(plugin):
            prop, data = s(r.get("Property")), s(r.get("Data"))
            if "command" not in prop.lower() or not data or "history" in prop.lower() and not data.strip():
                continue
            if re.fullmatch(r"(0x[0-9a-f]+|\d+)", data, re.I):
                continue  # counters and pointers, not command text
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "command": data, "source": plugin})
    return unique(out, ("pid", "command"))


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

@engine("services_suspicious", requires={"windows": ["windows.svcscan"]}, oses=W)
def services_suspicious(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = compile_regex_list(params.get("temp_like_paths"))
    if not rx:
        return []
    allow = ctx.bl("service_path_allowlist", []) or []
    out = []
    for r in ctx.rows("windows.svcscan"):
        name = s(r.get("Name"))
        paths = [s(r.get("Binary")), s(r.get("Binary (Registry)")), s(r.get("Dll"))]
        hit = next((p for p in paths if p and rx.search(p)), "")
        if not hit:
            continue
        if any(s(e.get("service_name")) == name and safe_regex(e.get("image_path_regex"))
               and safe_regex(e.get("image_path_regex")).search(hit) for e in allow):
            continue
        out.append({"ServiceName": name, "Display": s(r.get("Display")), "ImagePath": hit,
                    "Start": s(r.get("Start")), "State": s(r.get("State")), "Pid": s(r.get("PID")),
                    "pid": s(r.get("PID"))})
    return out


@engine("scheduled_tasks_suspicious", requires={"windows": ["windows.registry.scheduled_tasks"]}, oses=W)
def scheduled_tasks_suspicious(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx_path = compile_regex_list(params.get("temp_like_paths"))
    exts = params.get("risky_exts") or []
    rx_ext = re.compile(r"\.(" + "|".join(re.escape(e) for e in exts) + r")\b", re.I) if exts else None
    rx_cmd = re.compile(r"(-enc(odedcommand)?\s|iex\b|downloadstring|frombase64string|mshta|regsvr32\s+/i:|"
                        r"rundll32\s+.*,|certutil|bitsadmin)", re.I)
    out = []
    for r in ctx.rows("windows.registry.scheduled_tasks"):
        action = s(r.get("Action"))
        args = s(r.get("Action Arguments"))
        text = f"{action} {args} {s(r.get('Working Directory'))}"
        reasons = []
        if rx_path and rx_path.search(text):
            reasons.append("runs from a user-writable/temp path")
        if rx_cmd.search(text):
            reasons.append("suspicious interpreter/LOLBin arguments")
        if rx_ext and rx_ext.search(args):
            reasons.append("script/binary passed as argument")
        if reasons:
            out.append({"TaskName": s(r.get("Task Name")), "Action": action, "Arguments": args,
                        "Enabled": s(r.get("Enabled")), "LastRun": s(r.get("Last Run Time")),
                        "TaskLine": f"{s(r.get('Task Name'))}: {action} {args}".strip(),
                        "Notes": "; ".join(reasons)})
    return out


def _printkey_jobs(os_key: str, params: Dict[str, Any]) -> List[tuple]:
    jobs = []
    for key in params.get("keys", []) or []:
        key = s(key).replace("\\\\", "\\")
        jobs.append(("windows.registry.printkey", ("--key", key)))
        # HKLM\SOFTWARE hive root is "SOFTWARE", so its keys have no "Software\" prefix.
        # Per-user keys (RecentDocs) exist only in NTUSER hives, so they get no HKLM variant.
        if key.lower().startswith("software\\") and "\\recentdocs" not in key.lower():
            jobs.append(("windows.registry.printkey", ("--key", key[len("software\\"):])))
    return jobs


def _printkey_engine(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = safe_regex(params.get("value_regex"))
    out = []
    from ..vol import job_key
    for plugin, args in _printkey_jobs(ctx.os, params):
        for r in ctx.job_rows(job_key(plugin, args)):
            if s(r.get("Type")) == "Key":
                continue
            data = s(r.get("Data")).strip('"')
            if not data or (rx and not rx.search(data)):
                continue
            out.append({"Key": s(r.get("Key")), "Name": s(r.get("Name")), "Type": s(r.get("Type")),
                        "Decoded": data, "LastWrite": s(r.get("Last Write Time"))})
    return unique(out, ("Key", "Name", "Decoded"))


engine("registry_printkey_matches", requires={"windows": []}, jobs=_printkey_jobs, oses=W)(_printkey_engine)
engine("registry_printkey_match", requires={"windows": []}, jobs=_printkey_jobs, oses=W)(_printkey_engine)


@engine("shimcache_user_writable", requires={"windows": ["windows.shimcachemem"]}, oses=W)
def shimcache_user_writable(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Programs in user-writable folders recorded by the Application Compatibility Cache.
    Shimcache shows the file was present (and on XP usually looked up for execution); its
    timestamps are file metadata and cache-update times, not proof of when it ran.
    """
    rx = compile_regex_list(params.get("temp_like_paths"))
    exe = re.compile(r"\.(exe|scr|com|pif|bat|cmd|ps1|vbs|js|hta|dll)$", re.I)
    out = []
    for r in ctx.rows("windows.shimcachemem"):
        path = s(r.get("File Path"))
        if not exe.search(path) or not (rx and rx.search(path)):
            continue
        out.append({"Path": path, "FileLastModified": s(r.get("Last Modified")),
                    "CacheEntryUpdated": s(r.get("Last Update")), "ExecFlag": s(r.get("Exec Flag")),
                    "FileSize": s(r.get("File Size")),
                    "Meaning": "The file existed at this path. Last Modified is the file's own timestamp; "
                               "the cache-update time is when Windows recorded it, not a confirmed run time."})
    return out


@engine("userassist_suspicious", requires={"windows": ["windows.registry.userassist"]}, oses=W)
def userassist_suspicious(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = compile_literal_list(params.get("any_path_contains"))
    if not rx:
        return []
    out = []
    for r in ctx.rows("windows.registry.userassist"):
        name = s(r.get("Name"))
        if name and rx.search(name):
            out.append({"Path": name, "Count": s(r.get("Count")), "LastUpdated": s(r.get("Last Updated")),
                        "Hive": s(r.get("Hive Name"))})
    return unique(out, ("Path", "Hive"))


@engine("sessions_anomalous", requires={"windows": ["windows.sessions"]}, oses=W)
def sessions_anomalous(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    Volatility 3's sessions plugin has no authentication-package column, so the
    old NTLM/Kerberos check could not work (and flagged normal logons anyway).
    This flags shells/LOLBins running in a session owned by an account that is
    not in the baseline's ignore list.
    """
    ignore = [s(u).lower() for u in ctx.bl("sessions.ignore_users", []) or []]
    shells = re.compile(params.get("process_regex") or
                        r"^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$", re.I)
    out = []
    for r in ctx.rows("windows.sessions"):
        user = s(r.get("User Name"))
        if not user or user.split("\\")[-1].lower() in ignore:
            continue
        proc = s(r.get("Process"))
        if shells.search(proc):
            out.append({"SessionId": s(r.get("Session ID")), "SessionType": s(r.get("Session Type")),
                        "User": user, "pid": s(r.get("Process ID")), "Process": proc})
    return out


# ---------------------------------------------------------------------------
# File system
# ---------------------------------------------------------------------------

@engine("filescan_path_match", requires={"windows": ["windows.filescan"]}, oses=W)
def filescan_path_match(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx_path = compile_regex_list(params.get("any_path_contains"))
    rx_name = compile_literal_list(params.get("any_name_contains"))
    exts = params.get("any_file_ext") or []
    rx_ext = re.compile(r"\.(" + "|".join(re.escape(e) for e in exts) + r")$", re.I) if exts else None
    allow = [safe_regex(e.get("path_regex")) for e in ctx.bl("file_path_allowlist", []) or []]
    out = []
    for r in ctx.rows("windows.filescan"):
        path = s(r.get("Name"))
        if not path or any(a and a.search(path) for a in allow):
            continue
        fname = basename(path)
        # Path rules need a risky extension too; otherwise every temp file matches.
        path_hit = bool(rx_path and rx_path.search(path) and (rx_ext is None or rx_ext.search(path)))
        name_hit = bool(rx_name and rx_name.search(fname))
        if not rx_path and not rx_name and rx_ext and rx_ext.search(path):
            path_hit = True
        if path_hit or name_hit:
            out.append({"Offset": hexs(r.get("Offset")), "Path": path})
    return unique(out, ("Path",))


_ARCHIVE_EXT = re.compile(r"\.(zip|rar|7z|tar|tar\.gz|tgz|gz|bz2|cab|iso)$", re.I)
_ARCHIVE_PATH = re.compile(r"(\\temp\\|\\appdata\\|\\application data\\|\\local settings\\|\\users\\[^\\]+\\(desktop|downloads|documents)\\|"
                           r"\\programdata\\|\\users\\public\\|\\\$recycle\.bin\\)", re.I)


@engine("archive_staging", requires={"windows": ["windows.filescan"]}, oses=W)
def archive_staging(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("windows.filescan"):
        path = s(r.get("Name"))
        if _ARCHIVE_EXT.search(path) and _ARCHIVE_PATH.search(path):
            out.append({"Offset": hexs(r.get("Offset")), "Path": path,
                        "Notes": "Archive in a user-writable path - possible staging before exfiltration."})
    return unique(out, ("Path",))


# ---------------------------------------------------------------------------
# Masquerading
# ---------------------------------------------------------------------------

_SYSTEM_BINARIES = ["svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "wininit.exe",
                    "winlogon.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe",
                    "rundll32.exe", "lsm.exe", "explorer.exe", "taskhost.exe", "searchindexer.exe"]


@engine("verinfo_mismatch", requires={"windows": PROC_REQ["windows"] + ["windows.malware.pebmasquerade"]}, oses=W)
def verinfo_mismatch(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    A process named like a Windows system binary but running from outside the
    system directories (svchost.exe from C:\\Users\\…), plus PEB spoofing found
    by windows.malware.pebmasquerade.
    """
    sys_rx = safe_regex(params.get("system_dir_regex") or r"\\windows\\(system32|syswow64)\\")
    win_rx = re.compile(r"^(\\systemroot\\|[a-z]:\\windows\\)[^\\]+$", re.I)  # explorer.exe lives in C:\Windows
    out = []
    for p in processes(ctx).values():
        name, path = s(p.get("name")).lower(), normalize_win_path(p.get("path"))
        if not path or not name_matches(name, _SYSTEM_BINARIES):
            continue
        if sys_rx and sys_rx.search(path) or win_rx.search(path):
            continue
        out.append({"pid": p["pid"], "name": p["name"], "path": path,
                    "Notes": "System binary name running from a non-system path (masquerading)."})
    for r in ctx.rows("windows.malware.pebmasquerade"):
        kernel_name = basename(s(r.get("EPROCESS_SeAudit_ImageFileName"))).lower()
        peb_name = basename(s(r.get("PEB_ImageFilePath"))).lower()
        if not (kernel_name and peb_name) or kernel_name == peb_name:
            continue  # same file; the plugin also flags \Device\… vs C:\… and letter-case differences
        if truthy(r.get("PEB_ImageFilePath_Spoofed")) or truthy(r.get("PEB_CommandLine_Spoofed")):
            out.append({"pid": s(r.get("PID")), "name": s(r.get("EPROCESS_ImageFileName")),
                        "path": s(r.get("PEB_ImageFilePath")),
                        "Notes": "PEB image path / command line does not match the kernel's record (spoofed)."})
    return out


# ---------------------------------------------------------------------------
# Kernel
# ---------------------------------------------------------------------------

_KERNEL_IMAGES = r"^(ntoskrnl|ntkrnlmp|ntkrnlpa|ntkrpamp|ntkrla57|win32k|win32kbase|win32kfull|hal)(\.sys|\.exe)?$"


@engine("windows_ssdt_hooks", requires={"windows": ["windows.ssdt"]}, oses=W)
def windows_ssdt_hooks(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    allowed = safe_regex(params.get("allowed_modules_regex_v3") or _KERNEL_IMAGES)
    out = []
    for r in ctx.rows("windows.ssdt"):
        mod = s(r.get("Module"))
        if mod and allowed.search(mod):
            continue
        out.append({"Index": s(r.get("Index")), "Address": hexs(r.get("Address")), "Module": mod or "UNKNOWN",
                    "Symbol": s(r.get("Symbol")), "Notes": "SSDT entry points outside the kernel image"})
    return out


# Callback types Volatility finds by walking a kernel list; the rest are carved by pool-tag
# scanning, which also matches freed pool memory, so their pointers may be stale.
LIST_WALKED_CALLBACKS = {"PspCreateProcessNotifyRoutine", "PspCreateThreadNotifyRoutine",
                         "PspLoadImageNotifyRoutine", "KeBugCheckCallbackListHead",
                         "KeBugCheckReasonCallbackListHead", "CmRegisterCallback", "CmRegisterCallbackEx"}
CALLBACK_REQ = {"windows": ["windows.callbacks", "windows.modules|windows.callbacks",
                            "windows.modscan|windows.callbacks"]}


def _module_ranges(ctx: Ctx) -> List[tuple]:
    out = []
    for name in ("windows.modules", "windows.modscan"):
        for m in ctx.rows(name):
            base, size = to_int(m.get("Base")), to_int(m.get("Size"))
            if base and size:
                out.append((base, base + size, s(m.get("Name"))))
    return out


def classify_callbacks(ctx: Ctx) -> List[dict]:
    """Every callback with its resolved owner and an assessment."""
    ranges = _module_ranges(ctx)
    is64 = any(r[0] > 0xFFFFFFFF for r in ranges) or any((to_int(r.get("Callback")) or 0) > 0xFFFFFFFF
                                                          for r in ctx.rows("windows.callbacks"))
    out = []
    for r in ctx.rows("windows.callbacks"):
        addr = to_int(r.get("Callback"))
        typ = s(r.get("Type"))
        reported = s(r.get("Module"))
        reported = "" if reported.upper() in ("", "UNKNOWN", "N/A", "NONE") else reported
        owner = next((n for lo, hi, n in ranges if addr is not None and lo <= addr < hi), "")
        # x64 kernel addresses may appear sign-extended (0xFFFFF800...) or as raw 48-bit values (0xF800...)
        kernel = addr is not None and ((addr >= 0xFFFF800000000000 or 0x800000000000 <= addr < 0x1000000000000)
                                       if is64 else 0x80000000 <= addr <= 0xFFFFFFFF)
        source = "kernel list walk" if typ in LIST_WALKED_CALLBACKS else "pool-tag scan (may include freed memory)"
        if addr is None:
            assessment = "unavailable"
        elif not kernel:
            assessment = "invalid_pointer"
        elif reported or owner:
            assessment = "in_module"
        elif not ranges:
            assessment = "owner_unresolved"        # module list itself is unavailable
        elif typ in LIST_WALKED_CALLBACKS:
            assessment = "outside_modules"         # live registration, handler in no module
        else:
            assessment = "outside_modules_carved"  # carved structure, handler in no module
        out.append({"Type": typ, "Callback": hexs(addr), "Source": source,
                    "OwnerModule": reported or owner or "none found",
                    "OwnerResolution": ("reported by Volatility" if reported else
                                        f"checked against {len(ranges)} module ranges" if ranges else
                                        "module list unavailable"),
                    "Symbol": s(r.get("Symbol")), "Detail": s(r.get("Detail")), "Assessment": assessment})
    return out


CALLBACK_MEANING = {
    "outside_modules": "Live callback registration whose handler is in no loaded or carved driver: "
                       "a common rootkit trait, but needs specialist confirmation.",
    "outside_modules_carved": "Callback structure carved from pool memory whose handler is in no known "
                              "driver. Carved structures can be freed leftovers, so ownership is unknown, "
                              "not proof of a rootkit.",
    "owner_unresolved": "The driver list could not be read, so the owner of this callback is unknown.",
    "invalid_pointer": "The handler pointer is not a kernel address: a stale or corrupted structure.",
    "unavailable": "No handler address was recovered.",
}


@engine("windows_callbacks_suspicious", requires=CALLBACK_REQ, oses=W)
def windows_callbacks_suspicious(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Live (list-walked) callbacks whose handler lies outside every known driver."""
    good = safe_regex(params.get("known_good_modules_regex"))
    flag_unlisted = bool(params.get("flag_unlisted_modules", False))
    out = []
    for c in classify_callbacks(ctx):
        if c["Assessment"] == "outside_modules" or (flag_unlisted and good and c["Assessment"] == "in_module"
                                                    and not good.search(c["OwnerModule"])):
            out.append({**c, "Meaning": CALLBACK_MEANING.get(c["Assessment"], "driver not on the allowlist")})
    return out


@engine("windows_callbacks_unverified", requires=CALLBACK_REQ, oses=W)
def windows_callbacks_unverified(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Callbacks whose ownership cannot be established: reported, but not as a rootkit."""
    return [{**c, "Meaning": CALLBACK_MEANING[c["Assessment"]]} for c in classify_callbacks(ctx)
            if c["Assessment"] in ("outside_modules_carved", "owner_unresolved", "invalid_pointer")]


@engine("modules_vs_modscan_diff", requires={"windows": ["windows.modules", "windows.modscan"]}, oses=W)
def modules_vs_modscan_diff(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    listed = {to_int(r.get("Base")) for r in ctx.rows("windows.modules")}
    listed_names = {s(r.get("Name")).lower() for r in ctx.rows("windows.modules")}
    out = []
    for r in ctx.rows("windows.modscan"):
        base, name = to_int(r.get("Base")), s(r.get("Name"))
        if not name or base in listed or name.lower() in listed_names:
            continue  # name check avoids stale pool copies of drivers that were reloaded
        out.append({"Module": name, "Base": hexs(base), "Path": s(r.get("Path")),
                    "Notes": "Driver found by pool scan but not in the loaded-module list (unlinked or unloaded)."})
    return out


@engine("registry_getcellroutine_hook", requires={"windows": ["windows.registry.getcellroutine"]}, oses=W)
def registry_getcellroutine_hook(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    good = re.compile(_KERNEL_IMAGES, re.I)
    out = []
    for r in ctx.rows("windows.registry.getcellroutine"):
        mod = s(r.get("GetCellRoutine Module"))
        if not good.search(mod):
            out.append({"Hive": s(r.get("Hive Name")), "OwnerModule": mod or "UNKNOWN",
                        "Handler": hexs(r.get("GetCellRoutine Handler"))})
    return out


@engine("registry_orphan_hives", requires={"windows": ["windows.registry.hivelist", "windows.registry.hivescan"]},
        oses=W)
def registry_orphan_hives(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    listed = {to_int(r.get("Offset")) for r in ctx.rows("windows.registry.hivelist")}
    if not listed:
        return []
    return [{"HiveOffset": hexs(r.get("Offset")), "HivePath": "(not in hive list)",
             "Notes": "Hive found by scanning but unlinked from the hive list."}
            for r in ctx.rows("windows.registry.hivescan") if to_int(r.get("Offset")) not in listed]


@engine("strings_ioc_match", requires={"windows": []},
        jobs=lambda os_key, p: [("windows.strings", ("--strings-file", p["_strings_file"]))]
        if p.get("_strings_file") else [], oses=W)
def strings_ioc_match(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    if not params.get("_strings_file"):
        return []
    from ..vol import job_key
    pats = [safe_regex(p) for p in params.get("patterns", [])]
    out = []
    for r in ctx.job_rows(job_key("windows.strings", ("--strings-file", params["_strings_file"]))):
        text = s(r.get("String"))
        for p in pats:
            if p and p.search(text):
                m = re.search(r"(\d+):", s(r.get("Result")))
                out.append({"pid": m.group(1) if m else "", "String": text[:300], "Location": s(r.get("Result")),
                            "Pattern": p.pattern})
                break
    return out[:500]


@engine("statistics_baseline_anomaly", requires={"windows": []}, oses=W)
def statistics_baseline_anomaly(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    return []  # windows.statistics only reports page counts; rule disabled in detections.yaml
