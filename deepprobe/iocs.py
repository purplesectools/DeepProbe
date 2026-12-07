"""Indicators of compromise from findings, as CSV for a SIEM, EDR or threat-intel platform."""

from __future__ import annotations

import csv
import io
import re
from typing import Any, Dict, List

from .engines import pid_of
from .util import is_external_ip, s

FIELDS = ["type", "value", "evidence_tier", "rule", "pid", "process", "context"]

_PROCESS_PATH_KEYS = ("path", "ImagePath", "MappedPath")
_FILE_KEYS = ("Path",)
_IP_KEYS = ("ForeignAddr", "ip")
_HASH = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")


def extract(findings: List[Dict[str, Any]], include_context: bool = False) -> List[Dict[str, str]]:
    """IOC rows from confirmed and suspicious findings (context findings only if asked)."""
    rows: Dict[tuple, Dict[str, str]] = {}

    def add(kind: str, value: str, f: dict, ev: dict, ctx: str = ""):
        value = s(value)
        if not value:
            return
        key = (kind, value.lower())
        if key in rows:
            return
        rows[key] = {"type": kind, "value": value, "evidence_tier": f.get("tier", ""), "rule": f["id"],
                     "pid": pid_of(ev), "process": s(ev.get("name") or ev.get("process") or ev.get("owner")),
                     "context": ctx or f.get("title", "")}

    for f in findings:
        if f["id"].startswith("correlation_"):
            continue
        if f.get("tier") == "context" and not include_context:
            continue
        for ev in f.get("evidence", []) or []:
            for k in _PROCESS_PATH_KEYS:
                if ev.get(k) and ("\\" in s(ev[k]) or "/" in s(ev[k])):
                    add("file_path", ev[k], f, ev, "executable or module")
            for k in _FILE_KEYS:
                if ev.get(k):
                    add("file_path", ev[k], f, ev)
            for k in _IP_KEYS:
                ip = s(ev.get(k))
                if ip and is_external_ip(ip):
                    port = s(ev.get("ForeignPort"))
                    add("ip", ip, f, ev, f"remote port {port}" if port and port != "0" else "")
            if ev.get("LocalPort") and "known-bad port" in s(ev.get("Notes")):
                add("port", f"{s(ev.get('LocalAddr'))}:{s(ev.get('LocalPort'))}", f, ev, "known-bad port")
            if ev.get("SHA256"):
                add("sha256", ev["SHA256"], f, ev, f"memory region {s(ev.get('Start'))} extracted to "
                                                    f"artifacts/payloads/{s(ev.get('PayloadFile'))}")
            if ev.get("Indicator") and f["id"] == "memory_network_indicators":
                where = "inside the flagged region" if ev.get("InFlaggedRegion") else "elsewhere in process memory"
                add("url" if ev.get("Type") == "url" else "ip_in_memory", ev["Indicator"], f, ev,
                    f"string {where}; not a confirmed connection" + (" - KNOWN BAD" if ev.get("KnownBad") else ""))
            if ev.get("Decoded") and ev.get("Name"):
                add("autostart_command", s(ev["Decoded"])[:300], f, ev, "Run-key value data")
            if ev.get("command_line"):
                add("command_line", s(ev["command_line"])[:500], f, ev)
            if ev.get("ServiceName"):
                add("service", ev["ServiceName"], f, ev)
            if ev.get("TaskName"):
                add("scheduled_task", ev["TaskName"], f, ev)
            for k in ("Key",):
                if ev.get(k) and ev.get("Name"):
                    add("registry_value", f"{s(ev[k])}\\{s(ev['Name'])}", f, ev)
            for k in ("path", "Path"):
                for h in _HASH.findall(s(ev.get(k))):
                    add("possible_hash_from_filename", h, f, ev, "hex string in a file name; verify by hashing")
    order = {"confirmed": 0, "suspicious": 1, "context": 2}
    return sorted(rows.values(), key=lambda r: (order.get(r["evidence_tier"], 3), r["type"], r["value"]))


def to_csv(rows: List[Dict[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()
