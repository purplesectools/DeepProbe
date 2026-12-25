"""
Engines for memory-only attack traces that the first generation of rules did
not cover: process ghosting, Skeleton Key, vulnerable drivers (BYOVD), direct
system calls, Linux/macOS code injection and kernel hooks, keyboard-notifier
keyloggers, shared credential structures, fileless execution, reverse shells,
and an optional YARA scan of all process memory.

Each engine reads the columns Volatility 3 v2.28 prints (checked by
tests/test_volatility_contract.py).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..util import basename, hexdump_to_ascii, hexs, name_matches, s, unique
from . import Ctx, engine
from .common import is_listener, net_evidence, net_rows, processes

W = ("windows",)
L = ("linux",)
M = ("macos",)
LM = ("linux", "macos")


def _missing(value: Any) -> bool:
    """Volatility renders unresolved modules/symbols as null, 'N/A', 'UNKNOWN' or '-'."""
    v = s(value).strip()
    return v.upper() in ("", "N/A", "NA", "UNKNOWN", "-", "NONE", "NOT AVAILABLE", "<NOT AVAILABLE>")


# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------

@engine("process_ghosting", requires={"windows": ["windows.malware.processghosting"]}, oses=W)
def process_ghosting(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    A process whose image file was deleted (delete-pending / delete-on-close)
    or has no file object: process ghosting / doppelganging / herpaderping.
    The plugin only reports processes in that state.
    """
    out = []
    for r in ctx.rows("windows.malware.processghosting"):
        flags = [n for n in ("DeletePending", "DeleteOnClose") if r.get(n) in (True, 1, "True", "true")]
        why = ("image file is marked " + " and ".join(flags)) if flags else "image has no file object"
        out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "Base": hexs(r.get("Base")),
                    "path": s(r.get("Path")), "FILE_OBJECT": hexs(r.get("FILE_OBJECT")),
                    "Notes": f"Process started from a file that no longer exists ({why}): ghosting-style "
                             "evasion leaves exactly this trace."})
    return out


@engine("skeleton_key", requires={"windows": ["windows.malware.skeleton_key_check"]}, oses=W)
def skeleton_key(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("windows.malware.skeleton_key_check"):
        if r.get("Skeleton Key Found") in (True, 1, "True", "true"):
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")),
                        "rc4HmacInitialize": hexs(r.get("rc4HmacInitialize")),
                        "rc4HmacDecrypt": hexs(r.get("rc4HmacDecrypt")),
                        "Notes": "LSASS Kerberos RC4 routines point outside cryptdll: Skeleton Key patch "
                                 "(any password works for any account on this domain controller)."})
    return out


# Drivers abused to kill security tools or gain kernel access (LOLDrivers, ransomware "EDR killers").
VULNERABLE_DRIVERS = [
    "rtcore64.sys", "rtcore32.sys", "dbutil_2_3.sys", "dbutildrv2.sys", "gdrv.sys", "asio.sys", "asio2.sys",
    "asio3.sys", "atillk64.sys", "mhyprot.sys", "mhyprot2.sys", "mhyprot3.sys", "aswarpot.sys",
    "aswvmm.sys", "iqvw64e.sys", "iqvw32.sys", "zamguard64.sys", "zam64.sys", "amsdk.sys", "truesight.sys",
    "wnbios.sys", "wnbios64.sys", "ene.sys", "eneio64.sys", "rzpnk.sys", "viragt64.sys", "capcom.sys",
    "cpuz141.sys", "physmem.sys", "msio64.sys", "msio32.sys", "ntiolib.sys", "ntiolib_x64.sys",
    "amdryzenmasterdriver.sys", "ksapi64.sys", "procobsrvesx.sys", "tfsysmon.sys", "bdapiutil64.sys",
    "wsftprm.sys", "kevp64.sys", "nstr.sys", "hw.sys", "hwos2ec10x64.sys", "speedfan.sys", "winio64.sys",
    "winio32.sys", "glckio2.sys", "aodriver.sys", "elbycdio.sys", "lha.sys", "dbk64.sys", "kprocesshacker.sys",
    "procexp152.sys", "gmer64.sys", "sysdiag.sys", "probmon.sys", "smuol.sys", "iobitunlocker.sys",
]


@engine("vulnerable_driver", requires={"windows": ["windows.modules|windows.modscan"]}, oses=W)
def vulnerable_driver(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Known-vulnerable or abused drivers loaded (bring-your-own-vulnerable-driver)."""
    names = {n.lower() for n in VULNERABLE_DRIVERS + [s(x) for x in params.get("extra_drivers", []) or []]}
    allow = {s(x).lower() for x in params.get("allow_drivers", []) or []}
    out = []
    for plugin in ("windows.modules", "windows.modscan"):
        for r in ctx.rows(plugin):
            name = basename(s(r.get("Name")) or s(r.get("Path"))).lower()
            if name in names and name not in allow:
                out.append({"Driver": s(r.get("Name")), "Path": s(r.get("Path")), "Base": hexs(r.get("Base")),
                            "Source": plugin,
                            "Notes": "Driver with a known vulnerability that attackers load to kill security "
                                     "tools or run code in the kernel."})
    return unique(out, ("Driver",))


@engine("direct_syscalls", requires={"windows": ["windows.malware.direct_system_calls"]}, oses=W)
def direct_syscalls(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """System-call instructions outside ntdll/win32u: hooks-evading loaders (Cobalt Strike, Brute Ratel...)."""
    ignore = [s(x).lower() for x in params.get("ignore_processes", []) or []]
    out = []
    for r in ctx.rows("windows.malware.direct_system_calls"):
        name = s(r.get("Process"))
        if name_matches(name, ignore):
            continue
        out.append({"pid": s(r.get("PID")), "name": name, "Range": s(r.get("Range")),
                    "Address": hexs(r.get("Address")), "Disasm": s(r.get("Disasm"))[:200],
                    "Notes": "Code issues system calls directly instead of through ntdll, which bypasses "
                             "security-product hooks."})
    return unique(out, ("pid", "Address"))


# ---------------------------------------------------------------------------
# Linux and macOS
# ---------------------------------------------------------------------------

_JIT = ("java", "node", "chrome", "chromium", "firefox", "thunderbird", "code", "electron", "dotnet", "mono",
        "qemu-system", "pypy", "luajit", "julia", "Google Chrome", "Safari", "WebKit", "com.apple.WebKit")


@engine("unix_malfind", requires={"linux": ["linux.malware.malfind"], "macos": ["mac.malfind"]}, oses=LM)
def unix_malfind(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Writable+executable or anonymous executable memory in a Linux/macOS process."""
    plugin = "linux.malware.malfind" if ctx.os == "linux" else "mac.malfind"
    ignore = [s(x).lower() for x in (params.get("ignore_processes") or _JIT)]
    out = []
    for r in ctx.rows(plugin):
        name = s(r.get("Process"))
        if any(name.lower().startswith(i.lower()) for i in ignore):
            continue
        hexd = s(r.get("Hexdump"))
        elf = "ELF" in hexdump_to_ascii(hexd)[:8] or "7f 45 4c 46" in hexd[:80].lower()
        out.append({"pid": s(r.get("PID")), "name": name, "Start": hexs(r.get("Start")), "End": hexs(r.get("End")),
                    "Protection": s(r.get("Protection")), "Path": s(r.get("Path")) or "(anonymous)",
                    "Notes": ("ELF header in writable/executable or anonymous memory: an injected program."
                              if elf else "Writable+executable or anonymous executable memory: possible "
                                          "injected code (JIT engines also do this).")})
    return unique(out, ("pid", "Start"))


@engine("linux_kernel_hooks", requires={"linux": ["linux.malware.check_afinfo|linux.malware.check_idt|"
                                                  "linux.malware.tty_check"]}, oses=L)
def linux_kernel_hooks(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Network-protocol, interrupt and TTY handlers that point outside the kernel and known modules."""
    out = []
    for r in ctx.rows("linux.malware.check_afinfo"):     # the plugin lists hooked handlers only
        out.append({"Table": "afinfo", "Symbol": s(r.get("Symbol Name")), "Member": s(r.get("Member")),
                    "Handler": hexs(r.get("Handler Address")),
                    "Notes": "Network protocol handler hooked: typical of rootkits hiding connections."})
    for r in ctx.rows("linux.malware.check_idt"):
        if _missing(r.get("Module")) and _missing(r.get("Symbol")):
            out.append({"Table": "IDT", "Index": s(r.get("Index")), "Handler": hexs(r.get("Address")),
                        "Notes": "Interrupt handler outside the kernel and every known module."})
    for r in ctx.rows("linux.malware.tty_check"):
        if _missing(r.get("Module")) and _missing(r.get("Symbol")):
            out.append({"Table": "tty", "Name": s(r.get("Name")), "Handler": hexs(r.get("Address")),
                        "Notes": "TTY receive handler outside the kernel and every known module (keystroke "
                                 "capture or hidden shell)."})
    return out


@engine("linux_keyboard_notifier", requires={"linux": ["linux.malware.keyboard_notifiers"]}, oses=L)
def linux_keyboard_notifier(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("linux.malware.keyboard_notifiers"):
        if _missing(r.get("Module")) and _missing(r.get("Symbol")):
            out.append({"Handler": hexs(r.get("Address")),
                        "Notes": "Keyboard notifier in unknown code: a kernel keylogger."})
        elif s(r.get("Module")) and not _missing(r.get("Module")) and s(r.get("Module")) not in (
                params.get("allow_modules") or ["kernel", "vmlinux", "__kernel__"]):
            out.append({"Handler": hexs(r.get("Address")), "Module": s(r.get("Module")),
                        "Symbol": s(r.get("Symbol")),
                        "Notes": "A loaded module registered for every keystroke: check it is expected "
                                 "(accessibility or input software)."})
    return out


@engine("linux_shared_creds", requires={"linux": ["linux.malware.check_creds", "linux.pslist"]}, oses=L)
def linux_shared_creds(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """
    A user process sharing its credential structure with PID 1 or a kernel thread:
    rootkits give a process root by pointing it at init's credentials.  Kernel
    threads sharing init_cred among themselves is normal and is not reported.
    """
    table = processes(ctx)

    def kernel_side(pid: str) -> bool:
        p = table.get(pid) or {}
        return pid in ("0", "1", "2") or s(p.get("ppid")) == "2"

    out = []
    for r in ctx.rows("linux.malware.check_creds"):
        pids = [x.strip() for x in s(r.get("PIDs")).split(",") if x.strip()]
        users = [p for p in pids if not kernel_side(p)]
        if users and any(kernel_side(p) for p in pids):
            for pid in users:
                out.append({"pid": pid, "name": (table.get(pid) or {}).get("name", ""),
                            "CredVAddr": hexs(r.get("CredVAddr")), "SharedWith": ", ".join(pids[:12]),
                            "Notes": "User process shares the credential structure of init / kernel threads: "
                                     "a rootkit privilege-escalation trace."})
    return out


_FILELESS = re.compile(r"memfd:|^/(dev/shm|tmp|var/tmp|run/user/\d+)/.*\(deleted\)$|/proc/self/fd/\d+", re.I)


@engine("linux_fileless_exec", requires={"linux": ["linux.lsof", "linux.psaux"]}, oses=L)
def linux_fileless_exec(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Programs run from memory-only files (memfd) or from deleted files in temp locations."""
    out = []
    for r in ctx.rows("linux.lsof"):
        path = s(r.get("Path"))
        if _FILELESS.search(path):
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "fd": s(r.get("FD")), "Path": path,
                        "Notes": "Memory-only or deleted file held open: fileless execution pattern."})
    for p in processes(ctx).values():
        cmd = s(p.get("cmdline"))
        if re.match(r"^(/proc/self/fd/\d+|/dev/fd/\d+|memfd:)", cmd) or re.match(r"^/dev/shm/", cmd):
            out.append({"pid": p["pid"], "name": p.get("name", ""), "command_line": cmd[:300],
                        "Notes": "Process was started from a file descriptor or shared memory, not from disk."})
    return unique(out, ("pid", "Path", "command_line"))


_SHELLS = re.compile(r"^(sh|bash|dash|zsh|ksh|csh|tcsh|ash|busybox|cmd\.exe|powershell\.exe|pwsh(\.exe)?)$", re.I)


@engine("shell_with_network", requires={"windows": ["windows.netscan|windows.netstat"],
                                        "linux": ["linux.sockstat"], "macos": ["mac.netstat"]})
def shell_with_network(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """A command shell that itself owns an established internet connection: a reverse or bind shell."""
    out = []
    for c in net_rows(ctx):
        if not _SHELLS.match(s(c.get("owner"))):
            continue
        if c["state"] not in ("ESTABLISHED", "SYN_SENT", "CLOSE_WAIT") and not (c["state"] in ("LISTEN", "LISTENING")):
            continue
        if c["faddr"] in ("127.0.0.1", "::1") or c["faddr"].startswith("127."):
            continue
        listen = is_listener(c)
        out.append(net_evidence(c, Notes=("A shell is listening for network connections (bind shell)." if listen
                                          else "A shell owns an internet connection: reverse shell.")))
    return out


# ---------------------------------------------------------------------------
# macOS kernel hooks
# ---------------------------------------------------------------------------

@engine("mac_kernel_hooks", requires={"macos": ["mac.check_syscall|mac.check_sysctl|mac.check_trap_table"]}, oses=M)
def mac_kernel_hooks(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for plugin, table in (("mac.check_syscall", "syscall"), ("mac.check_trap_table", "trap table"),
                          ("mac.check_sysctl", "sysctl")):
        for r in ctx.rows(plugin):
            if _missing(r.get("Handler Module")):
                out.append({"Table": s(r.get("Table Name")) or table, "Index": s(r.get("Index") or r.get("Name")),
                            "Handler": hexs(r.get("Handler Address")),
                            "Notes": f"{table} handler points outside the kernel and every loaded kext (hooked)."})
    return out


# ---------------------------------------------------------------------------
# YARA over all process memory (opt-in: --yara-scan-memory)
# ---------------------------------------------------------------------------

def _yara_jobs(os_key: str, p: Dict[str, Any]):
    f = p.get("_yara_compiled")
    if not f:
        return []
    plugin = {"windows": "windows.vadyarascan", "linux": "linux.vmayarascan"}.get(os_key)
    return [(plugin, ("--yara-compiled-file", f))] if plugin else []


@engine("yara_memory_scan", requires={"windows": [], "linux": []}, jobs=_yara_jobs, oses=("windows", "linux"))
def yara_memory_scan(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """YARA rule matches in process memory (malware family, tool or packer signatures)."""
    jobs = _yara_jobs(ctx.os, params)
    if not jobs:
        return []
    from ..vol import job_key
    names = {p["pid"]: p.get("name", "") for p in processes(ctx).values()}
    ignore = {s(x).lower() for x in params.get("ignore_rules", []) or []}
    hits: Dict[tuple, dict] = {}
    for r in ctx.job_rows(job_key(jobs[0][0], jobs[0][1])):
        rule, pid = s(r.get("Rule")), s(r.get("PID"))
        if not rule or rule.lower() in ignore:
            continue
        k = (pid, rule)
        h = hits.setdefault(k, {"pid": pid, "name": s(r.get("ImageFileName")) or names.get(pid, ""),
                                "Rule": rule, "Offset": hexs(r.get("Offset")), "Matches": 0,
                                "Sample": s(r.get("Value"))[:80]})
        h["Matches"] += 1
    return list(hits.values())
