"""Network engines (all OSes) working on normalised connection rows."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List

from ..util import in_cidrs, is_external_ip, name_matches, safe_regex, s
from . import Ctx, engine
from .common import NET_PLUGINS, is_listener, net_evidence, net_rows

NET_REQ = {k: [v] for k, v in NET_PLUGINS.items()}


@engine("suspicious_connection", requires=NET_REQ)
def suspicious_connection(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    allow_cidrs = ctx.bl("network.allow_cidrs", []) or []
    allow_ports = {int(p) for p in ctx.bl("network.allow_ports", []) or [] if str(p).isdigit()}
    # A normal port is only normal for the programs that normally use it.  Without the list
    # (older baselines) the old behaviour - any owner - is kept.
    clients = ctx.bl("network.allowed_port_clients", None)
    out = []
    for c in net_rows(ctx):
        if is_listener(c) or not is_external_ip(c["faddr"]):
            continue
        if in_cidrs(c["faddr"], allow_cidrs):
            continue
        if c["fport"] in allow_ports and (clients is None or name_matches(c["owner"], clients)):
            continue
        out.append(net_evidence(c))
    return out


@engine("suspicious_port_activity", requires=NET_REQ)
def suspicious_port_activity(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    bad = {int(p) for p in params.get("suspicious_ports", []) if str(p).isdigit()}
    out = []
    for c in net_rows(ctx):
        hit = c["fport"] if c["fport"] in bad else (c["lport"] if c["lport"] in bad else None)
        if hit:
            out.append(net_evidence(c, Notes=f"Connection or listener on known-bad port {hit}."))
    return out


_LATERAL_PORTS = {445: "SMB", 5985: "WinRM HTTP", 5986: "WinRM HTTPS", 135: "RPC/DCOM", 4899: "RAdmin",
                  3389: "RDP", 22: "SSH", 5900: "VNC"}
_LATERAL_OK = ["system", "svchost.exe", "lsass.exe", "services.exe", "mstsc.exe", "msdtc.exe", "dfssvc.exe",
               "explorer.exe", "ssh", "sshd", "ssh.exe"]


@engine("lateral_movement_ports", requires=NET_REQ)
def lateral_movement_ports(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    ok = params.get("process_allowlist", _LATERAL_OK)
    out = []
    for c in net_rows(ctx):
        if is_listener(c) or c["faddr"] in ("127.0.0.1", "::1") or c["faddr"] == c["laddr"]:
            continue
        if c["fport"] not in _LATERAL_PORTS or name_matches(c["owner"], ok):
            continue
        out.append(net_evidence(c, name=c["owner"],
                                Notes=f"Outbound {_LATERAL_PORTS[c['fport']]} ({c['fport']}) from "
                                      f"unexpected process '{c['owner']}'."))
    return out


_EXFIL_OK = ["system", "svchost.exe", "msmpeng.exe", "searchprotocolhost.exe", "wmiprvse.exe", "iexplore.exe",
             "firefox.exe", "chrome.exe", "msedge.exe", "opera.exe", "brave.exe", "onedrive.exe", "teams.exe",
             "ms-teams.exe", "outlook.exe", "dropbox.exe", "googledrivefs.exe", "firefox", "chrome", "Safari"]


@engine("exfil_connections", requires=NET_REQ)
def exfil_connections(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    threshold = int(params.get("min_connections", 5))
    ok = params.get("process_allowlist", _EXFIL_OK)
    per = defaultdict(lambda: {"ips": set(), "count": 0, "name": "", "pid": ""})
    for c in net_rows(ctx):
        if "ESTABLISHED" not in c["state"] or not is_external_ip(c["faddr"]):
            continue
        if name_matches(c["owner"], ok):
            continue
        e = per[(c["pid"], c["owner"])]
        e["ips"].add(c["faddr"])
        e["count"] += 1
        e["name"], e["pid"] = c["owner"], c["pid"]
    return [{"pid": e["pid"], "name": e["name"], "owner": e["name"], "connection_count": e["count"],
             "unique_ips": len(e["ips"]), "sample_ips": ", ".join(sorted(e["ips"])[:5]),
             "Notes": f"{e['count']} established outbound connections to {len(e['ips'])} external IPs "
                      "- possible exfiltration (T1041)."}
            for e in per.values() if e["count"] >= threshold]


@engine("netscan_beacon_like", requires=NET_REQ)
def netscan_beacon_like(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    rx = safe_regex(params.get("suspicious_process_regex")) or re.compile(
        r"(rundll32|regsvr32|wmic|mshta|powershell|wscript|cscript|certutil|cmd)\.exe", re.I)
    out = []
    for c in net_rows(ctx):
        if is_listener(c) or not is_external_ip(c["faddr"]):
            continue
        if rx.search(c["owner"]):
            out.append(net_evidence(c, name=c["owner"],
                                    Notes=f"Script host / LOLBin '{c['owner']}' talking to an external IP."))
    return out
