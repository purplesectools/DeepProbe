"""Linux and macOS engines."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..util import compile_literal_list, compile_regex_list, hexs, s, to_int, unique
from . import Ctx, engine

L = ("linux",)
LM = ("linux", "macos")


@engine("linux_hidden_process", requires={"linux": ["linux.pslist", "linux.psscan"]}, oses=L)
def linux_hidden_process(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    listed = {s(r.get("PID")) for r in ctx.rows("linux.pslist")}
    if not listed:
        return []
    out = []
    for r in ctx.rows("linux.psscan"):
        pid, state = s(r.get("PID")), s(r.get("EXIT_STATE")).upper()
        if pid in listed or "EXIT" in state or "DEAD" in state or "ZOMBIE" in state:
            continue
        if s(r.get("TID")) and s(r.get("TID")) != pid:
            continue
        out.append({"pid": pid, "name": s(r.get("COMM")), "ppid": s(r.get("PPID")),
                    "Notes": "Task found by memory scan but missing from the task list (unlinked)."})
    return out


@engine("linux_syscall_hooks", requires={"linux": ["linux.malware.check_syscall"]}, oses=L)
def linux_syscall_hooks(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("linux.malware.check_syscall"):
        sym = s(r.get("Handler Symbol"))
        if sym and sym.upper() not in ("UNKNOWN", "N/A"):
            continue
        out.append({"Table": s(r.get("Table Name")), "Index": s(r.get("Index")),
                    "Handler": hexs(r.get("Handler Address")), "Symbol": sym or "UNKNOWN",
                    "Notes": "System call handler does not resolve to a kernel symbol (hooked)."})
    return out


@engine("linux_unsigned_module", requires={"linux": ["linux.malware.check_modules|linux.malware.hidden_modules",
                                                     "linux.lsmod"]}, oses=L)
def linux_unsigned_module(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for plugin, note in (("linux.malware.check_modules", "module in sysfs but not in the module list"),
                         ("linux.malware.hidden_modules", "module hidden from the module list")):
        for r in ctx.rows(plugin):
            out.append({"Module": s(r.get("Module Name")), "Offset": hexs(r.get("Offset")),
                        "Taints": s(r.get("Taints")), "Notes": note})
    for r in ctx.rows("linux.lsmod"):
        taints = s(r.get("Taints"))
        # Volatility renders taint flags by name, e.g. "OOT_MODULE,UNSIGNED_MODULE"
        if "UNSIGNED_MODULE" in taints.upper():
            out.append({"Module": s(r.get("Module Name")), "Offset": hexs(r.get("Offset")),
                        "Taints": taints, "Notes": "unsigned kernel module loaded"})
    return unique(out, ("Module", "Notes"))


@engine("lsof_suspicious_open", requires={"linux": ["linux.lsof"], "macos": ["mac.lsof"]}, oses=LM)
def lsof_suspicious_open(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx_path = compile_regex_list(params.get("any_path_contains"))
    rx_name = compile_literal_list(params.get("any_name_contains"))
    allow = [compile_regex_list([e.get("path_regex")]) for e in ctx.bl("file_path_allowlist", []) or []
             if e.get("path_regex")]
    plugin = "linux.lsof" if ctx.os == "linux" else "mac.lsof"
    out = []
    for r in ctx.rows(plugin):
        path = s(r.get("Path") or r.get("File Path"))
        if not path or path.startswith(("socket:", "pipe:", "anon_inode:")):
            continue
        if any(a and a.search(path) for a in allow):
            continue
        if (rx_path and rx_path.search(path)) or (rx_name and rx_name.search(path)):
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "fd": s(r.get("FD") or
                        r.get("File Descriptor")), "Path": path})
    return unique(out, ("pid", "Path"))


@engine("bash_history_grep", requires={"linux": ["linux.bash"], "macos": ["mac.bash"]}, oses=LM)
def bash_history_grep(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = compile_literal_list(params.get("suspicious_keywords"))
    if not rx:
        return []
    plugin = "linux.bash" if ctx.os == "linux" else "mac.bash"
    out = []
    for r in ctx.rows(plugin):
        cmd = s(r.get("Command"))
        m = rx.search(cmd)
        if m:
            out.append({"pid": s(r.get("PID")), "User": s(r.get("Process")), "Command": cmd,
                        "Time": s(r.get("CommandTime")), "keyword": m.group(0)})
    return out


@engine("linux_ldpreload", requires={"linux": ["linux.envars"]}, oses=L)
def linux_ldpreload(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("linux.envars"):
        key = s(r.get("KEY"))
        if key in ("LD_PRELOAD", "LD_AUDIT") or (key == "LD_LIBRARY_PATH" and re.search(r"/(tmp|dev/shm|var/tmp)/",
                                                                                         s(r.get("VALUE")))):
            out.append({"pid": s(r.get("PID")), "name": s(r.get("COMM")), "variable": key,
                        "value": s(r.get("VALUE")), "Notes": f"{key} set - shared-object injection / hijack."})
    return out


_CRON_CMD = re.compile(r"(crontab\s+(-e|-r|-l\s*\|)|>>?\s*/etc/cron|/var/spool/cron|echo .*\*\s+\*\s+\*|"
                       r"systemctl\s+(enable|daemon-reload)|/etc/systemd/system/.*\.service|"
                       r"/etc/rc\.local|~/.bashrc|/etc/profile\.d/)", re.I)


@engine("linux_cron_persistence", requires={"linux": ["linux.bash", "linux.lsof"]}, oses=L)
def linux_cron_persistence(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    out = []
    for r in ctx.rows("linux.bash"):
        cmd = s(r.get("Command"))
        if _CRON_CMD.search(cmd):
            out.append({"pid": s(r.get("PID")), "Command": cmd, "Time": s(r.get("CommandTime")),
                        "Notes": "Shell command that edits a cron/systemd/startup persistence location."})
    for r in ctx.rows("linux.lsof"):
        path = s(r.get("Path"))
        mode = s(r.get("Mode"))
        if re.search(r"^/(etc/cron|var/spool/cron|etc/systemd/system/)", path) and "w" in mode.lower():
            out.append({"pid": s(r.get("PID")), "name": s(r.get("Process")), "Path": path,
                        "Notes": "Process holds a persistence location open for writing."})
    return out
