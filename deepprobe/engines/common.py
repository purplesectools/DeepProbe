"""Lookups shared by several engines: the process table and normalised network rows."""

from __future__ import annotations

import re
from typing import Dict, List

from ..util import first_token, s, to_int
from . import Ctx

PROC_INPUTS = {
    "windows": ("windows.pslist", "windows.psscan", "windows.cmdline", "windows.dlllist"),
    "linux": ("linux.pslist", "linux.psaux"),
    "macos": ("mac.pslist", "mac.psaux"),
}
# Requirement lists for engines that use the process table.
PROC_REQ = {
    "windows": ["windows.pslist", "windows.cmdline", "windows.dlllist"],
    "linux": ["linux.pslist", "linux.psaux"],
    "macos": ["mac.pslist", "mac.psaux"],
}
NET_PLUGINS = {
    "windows": "windows.netscan|windows.netstat",
    "linux": "linux.sockstat",
    "macos": "mac.netstat",
}
PROC_PLUGINS = {
    "windows": "windows.pslist",
    "linux": "linux.pslist",
    "macos": "mac.pslist",
}


def processes(ctx: Ctx) -> Dict[str, dict]:
    """
    PID -> {pid, ppid, name, path, cmdline, create_time, exit_time}.

    Windows pslist has no path column, so the image path comes from the first
    module in dlllist (the executable), falling back to the command line.
    """
    def build() -> Dict[str, dict]:
        table: Dict[str, dict] = {}
        if ctx.os == "windows":
            for r in ctx.rows("windows.pslist") or ctx.rows("windows.psscan"):
                pid = s(r.get("PID"))
                table[pid] = {"pid": pid, "ppid": s(r.get("PPID")), "name": s(r.get("ImageFileName")),
                              "path": "", "cmdline": "", "create_time": s(r.get("CreateTime")),
                              "exit_time": s(r.get("ExitTime")), "session": s(r.get("SessionId"))}
            for r in ctx.rows("windows.cmdline"):
                p = table.setdefault(s(r.get("PID")), {"pid": s(r.get("PID")), "name": s(r.get("Process"))})
                p["cmdline"] = s(r.get("Args"))
            seen = set()
            for r in ctx.rows("windows.dlllist"):
                pid = s(r.get("PID"))
                if pid in seen or pid not in table:
                    continue
                seen.add(pid)
                table[pid]["path"] = s(r.get("Path"))
            for p in table.values():
                if not p.get("path") and p.get("cmdline"):
                    tok = first_token(p["cmdline"])
                    if "\\" in tok or "/" in tok:
                        p["path"] = tok
        elif ctx.os == "linux":
            for r in ctx.rows("linux.pslist"):
                pid, tid = s(r.get("PID")), s(r.get("TID"))
                if tid and tid != pid:
                    continue  # thread, not a process leader
                table[pid] = {"pid": pid, "ppid": s(r.get("PPID")), "name": s(r.get("COMM")),
                              "path": "", "cmdline": "", "create_time": s(r.get("CREATION TIME")),
                              "exit_time": "", "uid": s(r.get("UID"))}
            for r in ctx.rows("linux.psaux"):
                p = table.setdefault(s(r.get("PID")), {"pid": s(r.get("PID")), "name": s(r.get("COMM"))})
                p["cmdline"] = s(r.get("ARGS"))
                tok = first_token(p["cmdline"])
                if tok.startswith("/"):
                    p["path"] = tok
        elif ctx.os == "macos":
            for r in ctx.rows("mac.pslist"):
                pid = s(r.get("PID"))
                table[pid] = {"pid": pid, "ppid": s(r.get("PPID")), "name": s(r.get("NAME")),
                              "path": "", "cmdline": "", "create_time": s(r.get("Start Time")),
                              "exit_time": "", "uid": s(r.get("UID"))}
            for r in ctx.rows("mac.psaux"):
                p = table.setdefault(s(r.get("PID")), {"pid": s(r.get("PID")), "name": s(r.get("Process"))})
                p["cmdline"] = s(r.get("Arguments"))
                tok = first_token(p["cmdline"])
                if tok.startswith("/"):
                    p["path"] = tok
        return table
    return ctx.memo("processes", build, ctx.available(*PROC_INPUTS.get(ctx.os, ())))


def net_rows(ctx: Ctx) -> List[dict]:
    """
    Normalised connections: pid, owner, proto, laddr, lport, faddr, fport, state, created.
    """
    def build() -> List[dict]:
        out: List[dict] = []
        if ctx.os == "windows":
            for r in ctx.rows("windows.netscan", "windows.netstat"):
                out.append({"pid": s(r.get("PID")), "owner": s(r.get("Owner")), "proto": s(r.get("Proto")),
                            "laddr": s(r.get("LocalAddr")), "lport": to_int(r.get("LocalPort")),
                            "faddr": s(r.get("ForeignAddr")), "fport": to_int(r.get("ForeignPort")),
                            "state": s(r.get("State")).upper(), "created": s(r.get("Created"))})
        elif ctx.os == "linux":
            for r in ctx.rows("linux.sockstat"):
                fam = s(r.get("Family"))
                if fam and "INET" not in fam.upper():
                    continue  # skip UNIX/NETLINK sockets
                out.append({"pid": s(r.get("PID")), "owner": s(r.get("Process Name")), "proto": s(r.get("Proto")),
                            "laddr": s(r.get("Source Addr")), "lport": to_int(r.get("Source Port")),
                            "faddr": s(r.get("Destination Addr")), "fport": to_int(r.get("Destination Port")),
                            "state": s(r.get("State")).upper(), "created": ""})
        elif ctx.os == "macos":
            for r in ctx.rows("mac.netstat"):
                proc = s(r.get("Process"))
                m = re.match(r"(.*?)/(\d+)$", proc)
                out.append({"pid": m.group(2) if m else "", "owner": m.group(1) if m else proc,
                            "proto": s(r.get("Proto")), "laddr": s(r.get("Local IP")),
                            "lport": to_int(r.get("Local Port")), "faddr": s(r.get("Remote IP")),
                            "fport": to_int(r.get("Remote Port")), "state": s(r.get("State")).upper(),
                            "created": ""})
        return out
    return ctx.memo("net_rows", build, ctx.available("windows.netscan", "windows.netstat", "linux.sockstat",
                                                     "mac.netstat"))


def is_listener(c: dict) -> bool:
    """Listeners and stale records (no remote port) are not active connections."""
    return (c["state"] in ("LISTENING", "LISTEN") or c["faddr"] in ("", "0.0.0.0", "::", "*")
            or not c.get("fport"))


def net_evidence(c: dict, **extra) -> dict:
    """Evidence dict using the key names the UI already renders."""
    ev = {"pid": c["pid"], "owner": c["owner"] or "(owner not recoverable from memory)", "LocalAddr": c["laddr"], "LocalPort": c["lport"],
          "ForeignAddr": c["faddr"], "ForeignPort": c["fport"], "State": c["state"], "Proto": c["proto"]}
    if c.get("created"):
        ev["Created"] = c["created"]
    ev.update(extra)
    return ev
